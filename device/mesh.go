/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/control"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
)

const (
	meshTick       = 100 * time.Millisecond
	resultInterval = 300 * time.Millisecond
	// WireGuard needs 5 seconds to repeat a handshake.
	minConnNextTry = 6 * time.Second
	maxConnNextTry = 5 * time.Minute
	// Two nodes find each other at the same time. If their handshakes cross, both fail, so one has to wait.
	// It still has to try, because the other one may be behind a NAT.
	secondTryDelay = 2 * time.Second
	// Peers which were found automatically are forgotten if nobody has had a connection for this time.
	forgetPeerAfter = 10 * time.Minute
)

// mesh keeps the connections with the other edges and measures them, unless everything is static. It
// gets the nodes and the routes from supernodes or, in P2P mode, from the other edges. If both are
// enabled, supernodes take precedence.
type mesh struct {
	device     *Device
	engine     *linkstate.Engine
	super      *superClient // nil without supernodes
	p2p        bool
	listedOnly bool

	// The rest is only used by run.
	known  []linkstate.KnownPeer
	routes mtypes.NextHopTable // from P2P mode, nil if they are not to be used
	found  map[NoisePublicKey]*foundPeer
	// addresses of this node
	local    localAddrs[control.Endpoint]
	host     localAddrs[netip.Addr] // all addresses of the computer
	external map[netip.Addr]bool    // seen by others
}

// foundPeer is the state of the attempts to connect with a peer.
type foundPeer struct {
	automatic bool // not in the config
	announced time.Time
	uplinks   map[conn.UplinkID]*attempt
	lastError string
}

type attempt struct {
	addrs []netip.AddrPort
	next  int
	wait  time.Duration
	at    time.Time
}

// endpoints are possible addresses for each uplink of a peer. The first one is tried first.
type endpoints map[conn.UplinkID][]netip.AddrPort

func (e endpoints) add(uplink conn.UplinkID, addr netip.AddrPort) {
	if !slices.Contains(e[uplink], addr) {
		e[uplink] = append(e[uplink], addr)
	}
}

func newMesh(device *Device, sk NoisePrivateKey) (*mesh, error) {
	config := &device.EdgeConfig.DynamicRoute
	version, _ := mtypes.ParseVersion(device.Version)
	m := &mesh{device: device, p2p: config.P2P.UseP2P, found: make(map[NoisePublicKey]*foundPeer)}
	switch config.P2P.TrustMode {
	case "", mtypes.TrustAnyJoined:
	case mtypes.TrustListedOnly:
		m.listedOnly = m.p2p
	default:
		return nil, fmt.Errorf("unknown TrustMode %q", config.P2P.TrustMode)
	}
	if config.SuperNode.UseSuperNode {
		m.super = newSuperClient(m, version)
	}
	var err error
	m.engine, err = linkstate.New(linkstate.Config{
		Node:        device.ID,
		Private:     linkstate.Key(sk),
		Public:      linkstate.Key(device.publicKey),
		Version:     version,
		MeasureOnly: !m.p2p,
		Params:      m.params(nil),
		ManualLatency: func(to mtypes.Vertex) (time.Duration, bool) {
			ms, ok := config.P2P.GraphRecalculateSetting.ManualLatency.Lookup(device.ID, to)
			return mtypes.S2TD(ms / 1000), ok
		},
		Clock: device.graph.GetCurrentTime,
		Send:  m.send,
		Logf: func(format string, args ...any) {
			if device.LogLevel.LogInternal {
				fmt.Printf("Internal: "+format+"\n", args...)
			}
		},
	})
	return m, err
}

// params returns the settings from a supernode, or from the config if it is nil.
func (m *mesh) params(super *control.Params) linkstate.Params {
	config := &m.device.EdgeConfig.DynamicRoute
	graph := &config.P2P.GraphRecalculateSetting
	p := control.Params{
		SendPingInterval:          config.SendPingInterval,
		PeerAliveTimeout:          config.PeerAliveTimeout,
		DampingFilterRadius:       config.DampingFilterRadius,
		AdditionalCost:            config.AdditionalCost,
		JitterTolerance:           graph.JitterTolerance,
		JitterToleranceMultiplier: graph.JitterToleranceMultiplier,
		RecalculateCoolDown:       graph.RecalculateCoolDown,
	}
	if super != nil {
		p = *super
		if p.AdditionalCost < 0 {
			p.AdditionalCost = config.AdditionalCost
		}
	}
	if p.SendPingInterval <= 0 {
		p.SendPingInterval = 5
	}
	return linkstate.Params{
		HelloInterval: mtypes.S2TD(p.SendPingInterval),
		DeadInterval:  mtypes.S2TD(p.PeerAliveTimeout),
		Cost:          mtypes.S2TD(p.AdditionalCost / 1000),
		FilterRadius:  int(min(p.DampingFilterRadius, 100)),
		Tolerance:     mtypes.S2TD(p.JitterTolerance / 1000),
		ToleranceRTT:  max(p.JitterToleranceMultiplier-1, 0),
		CoolDown:      mtypes.S2TD(p.RecalculateCoolDown),
	}
}

func (m *mesh) setParams(super *control.Params) {
	m.engine.SetParams(m.params(super))
	timeout := m.device.EdgeConfig.DynamicRoute.PeerAliveTimeout
	if super != nil {
		timeout = super.PeerAliveTimeout
	}
	m.device.SetAliveTimeout(mtypes.S2TD(timeout))
}

func (m *mesh) send(to linkstate.Key, msg []byte) {
	peer := m.device.LookupPeer(NoisePublicKey(to))
	if peer == nil {
		return
	}
	buf := make([]byte, path.EgHeaderLen+len(msg))
	header, _ := path.NewEgHeader(buf[:path.EgHeaderLen])
	header.SetSrc(m.device.ID)
	header.SetDst(peer.ID)
	copy(buf[path.EgHeaderLen:], msg)
	m.device.SendPacket(peer, path.LinkState, 0, buf)
}

func (m *mesh) receive(peer *Peer, msg []byte) error {
	return m.engine.Receive(linkstate.Key(peer.PublicKey), msg, time.Now())
}

// accepts reports whether frames of this node may be delivered.
func (m *mesh) accepts(src mtypes.Vertex) bool {
	return !m.listedOnly || m.device.EdgeConfig.DynamicRoute.P2P.AcceptUnlisted || m.device.lookupPeerByID(src) != nil
}

func (m *mesh) run() {
	var lastNeighbors, lastResult time.Time
	var wake chan struct{}
	if m.super != nil {
		wake = m.super.wake
	}
	ticker := time.NewTicker(meshTick)
	defer ticker.Stop()
	for !m.device.isClosed.Load() {
		now := time.Now()
		changed := m.super != nil && m.super.run(now)
		if changed || now.Sub(lastNeighbors) >= time.Second {
			lastNeighbors = now
			m.connect(now)
			m.engine.SetNeighbors(m.neighbors())
			if m.p2p {
				m.engine.SetEndpoints(m.localEndpoints(now))
			}
			m.updateOuterAddrs(now)
		}
		m.engine.Tick(now)
		if m.p2p && now.Sub(lastResult) >= resultInterval {
			if r := m.engine.Result(); r != nil {
				lastResult = now
				m.known = r.Peers
				m.external = make(map[netip.Addr]bool)
				for _, e := range r.External {
					m.external[e.Addr.Addr()] = true
				}
				if !m.device.EdgeConfig.DynamicRoute.P2P.GraphRecalculateSetting.StaticMode {
					m.routes = r.Routes
				}
			}
		}
		m.setRoutes()
		select {
		case <-ticker.C:
		case <-wake:
		}
	}
}

func (m *mesh) setRoutes() {
	routes := m.routes
	if m.super != nil && m.super.inUse != nil {
		routes = m.super.inUse.routes
	}
	if routes == nil {
		return // keep what there is
	}
	if m.device.LogLevel.LogInternal {
		if row := routes[m.device.ID]; !maps.Equal(m.device.graph.GetNHTable()[m.device.ID], row) {
			fmt.Printf("Internal: next hops: %v\n", row)
		}
	}
	m.device.graph.SetNHTable(routes)
}

// endpoints returns the addresses of a node. What others see is first, unless both nodes are behind the same NAT.
func (m *mesh) endpoints(k linkstate.KnownPeer) endpoints {
	slices.SortFunc(k.Endpoints, func(a, b linkstate.Endpoint) int { return a.Addr.Compare(b.Addr) })
	lists := [][]linkstate.Endpoint{k.Endpoints, k.Local}
	if m.device.EdgeConfig.DynamicRoute.P2P.SkipLocalIP {
		lists = lists[:1]
	} else if slices.ContainsFunc(k.Endpoints, func(e linkstate.Endpoint) bool { return m.external[e.Addr.Addr()] }) {
		slices.Reverse(lists)
	}
	addrs := make(endpoints)
	for _, list := range lists {
		for _, e := range list {
			addrs.add(e.Uplink, e.Addr)
		}
	}
	return addrs
}

func (m *mesh) localEndpoints(now time.Time) (list []linkstate.Endpoint) {
	for _, e := range m.local.get(now, func() []control.Endpoint {
		return m.device.localEndpoints(nil, m.device.EdgeConfig.DynamicRoute.P2P.SkipLocalIP, m.device.edgePeers())
	}) {
		list = append(list, linkstate.Endpoint{Uplink: e.Uplink, Addr: e.Addr})
	}
	return
}

func (m *mesh) neighbors() (list []linkstate.Peer) {
	for _, peer := range m.device.edgePeers() {
		live := peer.LiveEndpoints()
		n := linkstate.Peer{ID: peer.ID, Key: linkstate.Key(peer.PublicKey), Live: len(live) > 0}
		if m.p2p {
			for uplink, addrs := range live {
				for _, addr := range addrs {
					n.Endpoints = append(n.Endpoints, linkstate.Endpoint{Uplink: uplink, Addr: addr})
				}
			}
		}
		list = append(list, n)
	}
	return
}

// connect adds new peers and tries the endpoints that supernodes or other nodes have reported.
func (m *mesh) connect(now time.Time) {
	superDecides := m.super != nil && m.super.inUse != nil
	if m.super != nil {
		for pk, member := range m.super.members {
			f := m.get(pk)
			f.announced = now
			if peer := m.device.LookupPeer(pk); peer != nil {
				m.try(f, peer, member.endpoints, now)
			} else if superDecides {
				peer, err := m.device.NewPeer(pk, member.id, false, 0)
				if m.failed(f, member.id, err) {
					continue
				}
				f.automatic = true
				peer.SetPSK(member.psk)
				m.try(f, peer, member.endpoints, now)
			}
		}
	}
	for _, k := range m.known {
		pk := NoisePublicKey(k.Key)
		if superDecides && m.super.members[pk] != nil {
			continue
		}
		f := m.get(pk)
		if k.Announced {
			f.announced = now
		}
		peer := m.device.LookupPeer(pk)
		if peer == nil {
			if m.listedOnly || !k.Announced || superDecides {
				continue
			}
			var err error
			peer, err = m.add(pk, k.ID, now)
			if m.failed(f, k.ID, err) {
				continue
			}
			f.automatic = true
		}
		m.try(f, peer, m.endpoints(k), now)
	}
	if !m.p2p || superDecides {
		return
	}
	for pk, f := range m.found {
		peer := m.device.LookupPeer(pk)
		if peer != nil && peer.IsPeerAlive() {
			f.announced = now
		}
		if now.Sub(f.announced) > forgetPeerAfter {
			if peer != nil && f.automatic {
				m.device.removePeer(peer)
			}
			delete(m.found, pk)
		}
	}
}

func (m *mesh) get(pk NoisePublicKey) *foundPeer {
	f := m.found[pk]
	if f == nil {
		f = &foundPeer{uplinks: make(map[conn.UplinkID]*attempt)}
		m.found[pk] = f
	}
	return f
}

// failed logs an error once.
func (m *mesh) failed(f *foundPeer, id mtypes.Vertex, err error) bool {
	if err == nil {
		f.lastError = ""
		return false
	}
	if err.Error() != f.lastError {
		f.lastError = err.Error()
		m.device.log.Errorf("Can't add node %v: %v", id.ToString(), err)
	}
	return true
}

// try starts handshakes with uplinks of the peer which don't work, with one address at a time.
func (m *mesh) try(f *foundPeer, peer *Peer, addrs endpoints, now time.Time) {
	for uplink, list := range addrs {
		a := f.uplinks[uplink]
		if a == nil || !slices.Equal(a.addrs, list) {
			a = &attempt{addrs: list, wait: max(mtypes.S2TD(m.device.EdgeConfig.DynamicRoute.ConnNextTry), minConnNextTry), at: now}
			if bytes.Compare(m.device.publicKey[:], peer.PublicKey[:]) > 0 {
				a.at = now.Add(secondTryDelay)
			}
			f.uplinks[uplink] = a
		}
		if now.Before(a.at) || !peer.tryEndpoint(uplink, a.addrs[a.next%len(a.addrs)]) {
			continue
		}
		a.at = now.Add(a.wait)
		if a.next++; a.next%len(a.addrs) == 0 {
			a.wait = min(a.wait*2, maxConnNextTry)
		}
	}
}

// add adds a new peer. It takes the place of a dead one which was found with the same ID.
func (m *mesh) add(pk NoisePublicKey, id mtypes.Vertex, now time.Time) (*Peer, error) {
	if old := m.device.lookupPeerByID(id); old != nil {
		f := m.found[old.PublicKey]
		if f == nil || !f.automatic || old.IsPeerAlive() || now.Sub(f.announced) < m.device.aliveTimeout() {
			return nil, errors.New("another node has the same NodeID")
		}
		m.device.removePeer(old)
	}
	return m.device.NewPeer(pk, id, false, 0)
}

// maxEndpoints limits how many addresses of one uplink are given to other nodes.
const maxEndpoints = 4

// LiveEndpoints returns the addresses which every uplink of the peer has now. There may be several,
// if a NAT uses another one for each of our uplinks.
func (peer *Peer) LiveEndpoints() map[conn.UplinkID][]netip.AddrPort {
	ret := make(endpoints)
	for _, link := range peer.getLinks() {
		if !link.usable() {
			continue
		}
		addr, err := netip.ParseAddrPort(link.dst())
		if err != nil || addr.Addr().IsLinkLocalUnicast() {
			continue
		}
		ret.add(link.Remote, addr)
	}
	for uplink, list := range ret {
		slices.SortFunc(list, netip.AddrPort.Compare)
		ret[uplink] = list[:min(len(list), maxEndpoints)]
	}
	return ret
}

// tryEndpoint starts a handshake with this address on all links to the uplink of the peer which don't
// work. It returns false if there is none, or if the endpoint is fixed by the config.
func (peer *Peer) tryEndpoint(remote conn.UplinkID, dst netip.AddrPort) (tried bool) {
	peer.mu.Lock()
	defer peer.mu.Unlock()
	for _, local := range peer.device.bind.Uplinks() {
		if local.IsIPv6() != remote.IsIPv6() {
			continue
		}
		link, err := peer.getLinkLocked(LinkID{local, remote})
		if err != nil {
			return
		}
		if link.usable() || (peer.StaticConn && link.url != "") {
			continue
		}
		link.setEndpoint(dst)
		link.wg.SendKeepalive()
		tried = true
	}
	return
}
