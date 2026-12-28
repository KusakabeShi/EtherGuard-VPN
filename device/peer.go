/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	wg "golang.zx2c4.com/wireguard/device"
	"gopkg.in/yaml.v2"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const (
	// maxLinksPerPeer limits how many links a peer can create here.
	maxLinksPerPeer = 64
	// linkKeepalive keeps unused links ready if a peer has more than one.
	linkKeepalive = 25
	// linkTimeout is how long sent packets may stay unanswered before the link is considered dead.
	// WireGuard answers received data after at most KeepaliveTimeout.
	linkTimeout = wg.KeepaliveTimeout + 2*time.Second
)

// Peer is another node. All its links lead to the same place, users of a Peer don't see them.
type Peer struct {
	device    *Device
	ID        mtypes.Vertex
	PublicKey NoisePublicKey

	mu         sync.Mutex // protects everything below, unless noted otherwise
	stopped    bool
	psk        NoisePresharedKey
	keepalive  uint32
	StaticConn bool // if true, the endpoint is not written to the config file, and it will be reset periodically

	links  atomic.Pointer[[]*Link] // sorted by preference, replaced on change
	active atomic.Pointer[Link]    // the link in use, may be nil
	second atomic.Pointer[Link]    // for redundant packets, nil if there is none

	settings   linkSettings
	selection  selection
	traffic    atomic.Bool // sent since the last probe
	sequence   *sequence
	duplicates duplicates

	endpoint_trylist *endpoint_trylist
	SingleWayLatency filterwindow
}

// LinkID names a link by the uplinks of both sides. Both have the same address family.
type LinkID struct {
	Local, Remote conn.UplinkID
}

func (id LinkID) String() string { return fmt.Sprintf("%v->%v", id.Local, id.Remote) }

// Link is a WireGuard session between one uplink of this node and one of the peer.
type Link struct {
	LinkID
	peer *Peer
	wg   *wg.Peer
	url  string // configured endpoint, protected by peer.mu

	quality linkQuality

	waitingSince atomic.Int64 // unix nano of the first packet sent after the last one received
}

func newPeer(device *Device, pk NoisePublicKey, id mtypes.Vertex, keepalive uint32) *Peer {
	peer := &Peer{device: device, ID: id, PublicKey: pk, keepalive: keepalive, settings: device.linkSettings, sequence: newSequence()}
	peer.links.Store(new([]*Link))
	peer.endpoint_trylist = NewEndpoint_trylist(peer, mtypes.S2TD(device.EdgeConfig.DynamicRoute.PeerAliveTimeout), device.enabledAf())
	peer.SingleWayLatency.device = device
	peer.SingleWayLatency.Push(mtypes.Infinity)
	return peer
}

// enabledAf returns the address families which have an uplink.
func (device *Device) enabledAf() (af conn.EnabledAf) {
	for _, id := range device.bind.Uplinks() {
		if id.IsIPv6() {
			af.IPv6 = true
		} else {
			af.IPv4 = true
		}
	}
	return
}

func (peer *Peer) getLinks() []*Link { return *peer.links.Load() }

// getLinkLocked returns the link with this ID and creates it if necessary.
func (peer *Peer) getLinkLocked(id LinkID) (*Link, error) {
	links := peer.getLinks()
	for _, link := range links {
		if link.LinkID == id {
			return link, nil
		}
	}
	if peer.stopped {
		return nil, errors.New("peer was removed")
	}
	if len(links) >= maxLinksPerPeer {
		return nil, fmt.Errorf("peer %v has too many links", peer.ID.ToString())
	}
	link := &Link{LinkID: id, peer: peer}
	w, err := peer.device.wg.NewLink(wg.LinkKey{
		PublicKey: wg.NoisePublicKey(peer.PublicKey),
		Local:     uint8(id.Local),
		Remote:    uint8(id.Remote),
	}, link)
	if err != nil {
		return nil, err
	}
	link.wg = w
	w.SetPresharedKey(wg.NoisePresharedKey(peer.psk))

	links = append(append(make([]*Link, 0, len(links)+1), links...), link)
	prefer6 := peer.device.EdgeConfig.AfPrefer == 6
	sort.Slice(links, func(i, j int) bool {
		a, b := links[i], links[j]
		if a6, b6 := a.Local.IsIPv6(), b.Local.IsIPv6(); a6 != b6 {
			return a6 == prefer6
		}
		if a.Local != b.Local {
			return a.Local < b.Local
		}
		return a.Remote < b.Remote
	})
	peer.links.Store(&links)
	for _, l := range links {
		l.wg.SetPersistentKeepalive(uint16(peer.linkKeepalive(len(links))))
	}
	if peer.device.wg.IsUp() {
		w.Start() // otherwise wireguard-go starts it when the device comes up
	}
	return link, nil
}

func (peer *Peer) linkKeepalive(links int) uint32 {
	if peer.keepalive == 0 && links > 1 {
		return linkKeepalive
	}
	return min(peer.keepalive, 65535)
}

func (link *Link) setEndpoint(dst netip.AddrPort) {
	if link.dst() != dst.String() {
		link.wg.SetEndpoint(conn.NewEndpoint(link.Local, dst))
	}
}

// prepareLinks starts the handshake of all unused links, so that they are ready when they are needed.
// A single link waits for the first packet.
func (peer *Peer) prepareLinks() {
	links := peer.getLinks()
	if len(links) < 2 || !peer.device.wg.IsUp() {
		return // after coming up, wireguard-go sends a keepalive on each link
	}
	for _, link := range links {
		if link.wg.Endpoint() != nil && !link.wg.Established() {
			link.wg.SendKeepalive()
		}
	}
}

func (link *Link) dst() string {
	if ep := link.wg.Endpoint(); ep != nil {
		return ep.DstToString()
	}
	return ""
}

// usable reports whether packets sent through this link probably arrive.
func (link *Link) usable() bool {
	if !link.wg.Established() || link.quality.down.Load() {
		return false
	}
	waiting := link.waitingSince.Load()
	return waiting == 0 || time.Since(time.Unix(0, waiting)) < linkTimeout ||
		link.wg.LastReceived().UnixNano() >= waiting
}

// SetLinkMode overrides the mode from LinkSelect. It has to be called before the peer has links.
func (peer *Peer) SetLinkMode(mode string) (err error) {
	peer.settings.redundant, err = isRedundant(mode, peer.settings.redundant)
	return
}

// sharedISPs returns how many ISPs a link has in common with a failed one. They may have failed too.
func (link *Link) sharedISPs(failed *Link) (n int) {
	if failed == nil {
		return 0
	}
	if link.Local.ISP() == failed.Local.ISP() {
		n++
	}
	if link.Remote.ISP() == failed.Remote.ISP() {
		n++
	}
	return
}

// pickLink returns the link to send with. As long as that is usable, only selectLinks changes it.
func (peer *Peer) pickLink() *Link {
	active := peer.active.Load()
	if active != nil && active.usable() {
		return active
	}
	links := peer.getLinks()
	if best := peer.replacement(active); best != nil {
		peer.setActive(active, best)
		return best
	}
	// Nothing is established. Sending starts a handshake.
	if active != nil && active.wg.Endpoint() != nil {
		return active
	}
	for _, link := range links {
		if link.wg.Endpoint() != nil {
			return link
		}
	}
	return nil
}

func (link *Link) send(elem *wg.QueueOutboundElement, size int) {
	if link.waitingSince.Load() <= link.wg.LastReceived().UnixNano() {
		link.waitingSince.Store(time.Now().UnixNano())
	}
	link.wg.SendElement(elem, size)
}

func (peer *Peer) stop() {
	peer.mu.Lock()
	peer.stopped = true
	links := peer.getLinks()
	peer.links.Store(new([]*Link))
	peer.active.Store(nil)
	peer.second.Store(nil)
	peer.mu.Unlock()
	for _, link := range links {
		peer.device.wg.RemoveLink(link.wg)
	}
}

// LastReceived returns when the last packet arrived on any link.
func (peer *Peer) LastReceived() (last time.Time) {
	for _, link := range peer.getLinks() {
		if t := link.wg.LastReceived(); t.After(last) {
			last = t
		}
	}
	return
}

func (peer *Peer) IsPeerAlive() bool {
	return time.Since(peer.LastReceived()) <= mtypes.S2TD(peer.device.EdgeConfig.DynamicRoute.PeerAliveTimeout)
}

func (peer *Peer) SetPSK(psk NoisePresharedKey) {
	if !peer.device.IsSuperNode && peer.ID < mtypes.NodeID_Special && peer.device.EdgeConfig.DynamicRoute.P2P.UseP2P {
		peer.device.log.Verbosef("Preshared keys disabled in P2P mode.")
		return
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	peer.psk = psk
	for _, link := range peer.getLinks() {
		link.wg.SetPresharedKey(wg.NoisePresharedKey(psk))
	}
}

func (peer *Peer) getPSK() NoisePresharedKey {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	return peer.psk
}

func (peer *Peer) isStatic() bool {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	return peer.StaticConn
}

// SetEndpoints connects all local uplinks to these uplinks of the peer. It fails if there is no
// common address family, or if none of the endpoints can be resolved.
func (peer *Peer) SetEndpoints(urls map[conn.UplinkID]string, static bool) error {
	enabled := peer.device.enabledAf()
	addrs := make(map[conn.UplinkID]netip.AddrPort)
	var errs []error
	reachable := 0
	for remote, url := range urls { // without the lock, DNS may be slow
		if (remote.IsIPv6() && !enabled.IPv6) || (!remote.IsIPv6() && !enabled.IPv4) {
			continue
		}
		reachable++
		dst, err := resolve(url, remote)
		if err != nil {
			errs = append(errs, fmt.Errorf("endpoint %v: %w", remote, err))
		}
		addrs[remote] = dst
	}
	if reachable == 0 {
		return errors.New("no uplink has the address family of these endpoints")
	}

	peer.mu.Lock()
	defer peer.mu.Unlock()
	peer.StaticConn = static
	for remote, dst := range addrs {
		for _, local := range peer.device.bind.Uplinks() {
			if local.IsIPv6() != remote.IsIPv6() {
				continue
			}
			link, err := peer.getLinkLocked(LinkID{local, remote})
			if err != nil {
				return err
			}
			link.url = urls[remote]
			if dst.IsValid() { // otherwise RoutineResetEndpoint tries again
				link.setEndpoint(dst)
			}
		}
	}
	peer.prepareLinks()
	if len(errs) == reachable {
		return errors.Join(errs...)
	}
	for _, err := range errs {
		peer.device.log.Errorf("Peer %v: %v", peer.ID.ToString(), err)
	}
	return nil
}

func resolve(url string, uplink conn.UplinkID) (netip.AddrPort, error) {
	// LookupIP needs a route to the address, but the uplink may come up later.
	if addr, err := netip.ParseAddrPort(url); err == nil {
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		if addr.Addr().Is4() == uplink.IsIPv6() {
			return netip.AddrPort{}, fmt.Errorf("%v belongs to the other address family", url)
		}
		return addr, nil
	}
	_, addr, err := conn.LookupIP(url, uplink.Af(), 0)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.ParseAddrPort(addr)
}

// SetEndpointFromConnURL sets the endpoint of ISP 1 of the peer, in every address family connurl resolves to.
func (peer *Peer) SetEndpointFromConnURL(connurl string, af conn.EnabledAf, static bool) error {
	if peer.device.LogLevel.LogInternal {
		fmt.Printf("Internal: Set endpoint to %v for NodeID: %v static:%v\n", connurl, peer.ID.ToString(), static)
	}
	enabled := peer.device.enabledAf()
	urls := make(map[conn.UplinkID]string)
	var errs []error
	for _, ipv6 := range []bool{false, true} {
		id := conn.NewUplinkID(ipv6, 1)
		if (ipv6 && !(af.IPv6 && enabled.IPv6)) || (!ipv6 && !(af.IPv4 && enabled.IPv4)) {
			continue
		}
		if _, err := resolve(connurl, id); err != nil {
			errs = append(errs, err)
			continue
		}
		urls[id] = connurl
	}
	if len(urls) == 0 {
		return fmt.Errorf("can't use endpoint %v: %w", connurl, errors.Join(errs...))
	}
	return peer.SetEndpoints(urls, static)
}

// localIPs returns the local addresses used to reach the supernodes, which are reported to them.
func (device *Device) localIPs() (ip4, ip6 net.IP) {
	for _, peer := range device.superPeers() {
		c, err := net.Dial("udp", peer.GetEndpointDstStr())
		if err != nil {
			continue
		}
		IP := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		if v4 := IP.To4(); v4 != nil {
			ip4 = v4
		} else {
			ip6 = IP
		}
	}
	return
}

// resetEndpoints resolves the configured endpoints of dead links again.
func (peer *Peer) resetEndpoints() {
	timeout := max(mtypes.S2TD(peer.device.EdgeConfig.DynamicRoute.PeerAliveTimeout), linkTimeout)
	type target struct {
		link *Link
		url  string
	}
	var dead []target
	peer.mu.Lock()
	if peer.StaticConn { // the endpoint of a dynamic peer may be newer than the config
		for _, link := range peer.getLinks() {
			if link.url != "" && time.Since(link.wg.LastReceived()) > timeout {
				dead = append(dead, target{link, link.url})
			}
		}
	}
	peer.mu.Unlock()
	for _, t := range dead {
		dst, err := resolve(t.url, t.link.Remote)
		if err != nil {
			peer.device.log.Errorf("Failed to resolve %v: %v", t.url, err)
			continue
		}
		t.link.setEndpoint(dst)
	}
	if len(dead) > 0 {
		peer.prepareLinks()
	}
}

// GetEndpointDstStr returns the address in use, or an empty string if there is none.
func (peer *Peer) GetEndpointDstStr() string {
	if link := peer.pickLink(); link != nil {
		return link.dst()
	}
	return ""
}

// KnownPeer implements wg.LinkHandler.
func (device *Device) KnownPeer(pk wg.NoisePublicKey) bool {
	return device.LookupPeer(NoisePublicKey(pk)) != nil
}

// AcceptLink implements wg.LinkHandler. The peer has an uplink which isn't configured here.
func (device *Device) AcceptLink(key wg.LinkKey) bool {
	peer := device.LookupPeer(NoisePublicKey(key.PublicKey))
	id := LinkID{conn.UplinkID(key.Local), conn.UplinkID(key.Remote)}
	if peer == nil || !device.hasUplink(id.Local) || !id.Remote.Valid() || id.Local.IsIPv6() != id.Remote.IsIPv6() {
		return false
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if _, err := peer.getLinkLocked(id); err != nil {
		device.log.Errorf("Can't accept link %v: %v", id, err)
		return false
	}
	return true
}

func (device *Device) hasUplink(id conn.UplinkID) bool {
	for _, u := range device.bind.Uplinks() {
		if u == id {
			return true
		}
	}
	return false
}

// RoutineSaveEndpoints writes the current endpoints of dynamic peers to the config in P2P mode.
func (device *Device) RoutineSaveEndpoints() {
	if !device.EdgeConfig.DynamicRoute.P2P.UseP2P || !device.EdgeConfig.DynamicRoute.SaveNewPeers {
		return
	}
	for !device.isClosed.Load() {
		time.Sleep(10 * time.Second)
		changed := false
		for _, peer := range device.edgePeers() {
			if !peer.isStatic() && peer.IsPeerAlive() {
				changed = device.saveEndpoints(peer) || changed
			}
		}
		if changed {
			configbytes, _ := yaml.Marshal(device.EdgeConfig)
			if err := os.WriteFile(device.EdgeConfigPath, configbytes, 0644); err != nil {
				device.log.Errorf("Failed to save config: %v", err)
			}
		}
	}
}

func (device *Device) saveEndpoints(peer *Peer) (changed bool) {
	var url string
	var table mtypes.EndpointTable
	endpoints := peer.liveEndpoints()
	for id, addr := range endpoints {
		url = addr.String()
		table.Set(id, url)
	}
	if len(endpoints) == 0 {
		return false
	}
	if len(endpoints) == 1 && table.V4[1]+table.V6[1] != "" {
		table = mtypes.EndpointTable{} // EndPoint is enough for ISP 1
	} else {
		url = ""
	}
	pubkeystr := peer.PublicKey.ToString()
	for i := range device.EdgeConfig.Peers {
		p := &device.EdgeConfig.Peers[i]
		if p.NodeID == peer.ID && p.PubKey == pubkeystr {
			if p.Static {
				return false
			}
			if !p.Endpoints.IsZero() || !table.IsZero() { // keep uplinks which don't work now
				merged := p.Endpoints.Clone()
				for id, addr := range endpoints {
					merged.Set(id, addr.String())
				}
				if reflect.DeepEqual(merged, p.Endpoints) {
					return false
				}
				p.Endpoints = merged
				return true
			}
			if p.EndPoint == url {
				return false
			}
			p.EndPoint = url
			return true
		}
		if p.NodeID == peer.ID || p.PubKey == pubkeystr {
			return false // another node had this NodeID when the config was written
		}
	}
	device.EdgeConfig.Peers = append(device.EdgeConfig.Peers, mtypes.PeerInfo{
		NodeID:    peer.ID,
		PubKey:    pubkeystr,
		PSKey:     peer.getPSK().ToString(),
		EndPoint:  url,
		Endpoints: table,
	})
	return true
}
