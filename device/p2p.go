/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
)

const (
	p2pTick          = 100 * time.Millisecond
	p2pRouteInterval = 300 * time.Millisecond
	// WireGuard needs 5 seconds to repeat a handshake.
	minConnNextTry = 6 * time.Second
	maxConnNextTry = 5 * time.Minute
	// Two nodes find each other at the same time. If their handshakes cross, both fail, so one has to wait.
	// It still has to try, because the other one may be behind a NAT.
	secondTryDelay = 2 * time.Second
	// Peers which were found automatically are forgotten if nobody has had a connection for this time.
	forgetPeerAfter = 10 * time.Minute
)

// p2p finds other nodes and the routes to them.
type p2p struct {
	device     *Device
	engine     *linkstate.Engine
	listedOnly bool

	// The rest is only used by run.
	known []linkstate.KnownPeer
	found map[NoisePublicKey]*foundPeer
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

func newP2P(device *Device, sk NoisePrivateKey) (*p2p, error) {
	config := &device.EdgeConfig.DynamicRoute
	graph := &config.P2P.GraphRecalculateSetting
	version, _ := mtypes.ParseVersion(device.Version)
	interval := mtypes.S2TD(config.SendPingInterval)
	if interval <= 0 {
		interval = 5 * time.Second
	}
	p := &p2p{device: device, found: make(map[NoisePublicKey]*foundPeer)}
	switch config.P2P.TrustMode {
	case "", mtypes.TrustAnyJoined:
	case mtypes.TrustListedOnly:
		p.listedOnly = true
	default:
		return nil, fmt.Errorf("unknown TrustMode %q", config.P2P.TrustMode)
	}
	var err error
	p.engine, err = linkstate.New(linkstate.Config{
		Node:    device.ID,
		Private: linkstate.Key(sk),
		Public:  linkstate.Key(device.publicKey),
		Version: version,
		Params: linkstate.Params{
			HelloInterval: interval,
			DeadInterval:  mtypes.S2TD(config.PeerAliveTimeout),
			Cost:          mtypes.S2TD(config.AdditionalCost / 1000),
			FilterRadius:  int(min(config.DampingFilterRadius, 100)),
			Tolerance:     mtypes.S2TD(graph.JitterTolerance / 1000),
			ToleranceRTT:  max(graph.JitterToleranceMultiplier-1, 0),
			CoolDown:      mtypes.S2TD(graph.RecalculateCoolDown),
		},
		ManualLatency: func(to mtypes.Vertex) (time.Duration, bool) {
			for _, src := range []mtypes.Vertex{device.ID, mtypes.NodeID_Broadcast} {
				for _, dst := range []mtypes.Vertex{to, mtypes.NodeID_Broadcast} {
					if ms, ok := graph.ManualLatency[src][dst]; ok {
						return mtypes.S2TD(ms / 1000), true
					}
				}
			}
			return 0, false
		},
		Clock: device.graph.GetCurrentTime,
		Send:  p.send,
		Logf: func(format string, args ...any) {
			if device.LogLevel.LogInternal {
				fmt.Printf("Internal: P2P: "+format+"\n", args...)
			}
		},
	})
	return p, err
}

func (p *p2p) send(to linkstate.Key, msg []byte) {
	peer := p.device.LookupPeer(NoisePublicKey(to))
	if peer == nil {
		return
	}
	buf := make([]byte, path.EgHeaderLen+len(msg))
	header, _ := path.NewEgHeader(buf[:path.EgHeaderLen], p.device.EdgeConfig.Interface.MTU)
	header.SetSrc(p.device.ID)
	header.SetDst(peer.ID)
	copy(buf[path.EgHeaderLen:], msg)
	p.device.SendPacket(peer, path.LinkState, 0, buf)
}

func (p *p2p) receive(peer *Peer, msg []byte) error {
	return p.engine.Receive(linkstate.Key(peer.PublicKey), msg, time.Now())
}

// accepts reports whether frames of this node may be delivered.
func (p *p2p) accepts(src mtypes.Vertex) bool {
	return !p.listedOnly || p.device.EdgeConfig.DynamicRoute.P2P.AcceptUnlisted || p.device.lookupPeerByID(src) != nil
}

func (p *p2p) run() {
	var lastNeighbors, lastRoutes time.Time
	var routes mtypes.NextHopTable
	ticker := time.NewTicker(p2pTick)
	defer ticker.Stop()
	for ; !p.device.isClosed.Load(); <-ticker.C {
		now := time.Now()
		if now.Sub(lastNeighbors) >= time.Second {
			lastNeighbors = now
			p.connect(now)
			p.engine.SetNeighbors(p.neighbors())
			if routes != nil {
				p.device.graph.SetP2PRoutes(routes) // the table of the supernode may have expired
			}
		}
		p.engine.Tick(now)
		if now.Sub(lastRoutes) >= p2pRouteInterval {
			if r := p.engine.Result(); r != nil {
				lastRoutes = now
				p.known = r.Peers
				if p.device.LogLevel.LogInternal && !equalRow(routes[p.device.ID], r.Routes[p.device.ID]) {
					fmt.Printf("Internal: P2P: next hops: %v\n", r.Routes[p.device.ID])
				}
				routes = r.Routes
				p.device.graph.SetP2PRoutes(routes)
			}
		}
	}
}

func equalRow(a, b map[mtypes.Vertex]mtypes.Vertex) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func (p *p2p) neighbors() (list []linkstate.Peer) {
	for _, peer := range p.device.edgePeers() {
		n := linkstate.Peer{ID: peer.ID, Key: linkstate.Key(peer.PublicKey)}
		for uplink, addr := range peer.liveEndpoints() {
			n.Endpoints = append(n.Endpoints, linkstate.Endpoint{Uplink: uplink, Addr: addr})
		}
		list = append(list, n)
	}
	return
}

// connect adds new peers and tries the endpoints that other nodes have reported.
func (p *p2p) connect(now time.Time) {
	for _, k := range p.known {
		pk := NoisePublicKey(k.Key)
		f := p.found[pk]
		if f == nil {
			f = &foundPeer{uplinks: make(map[conn.UplinkID]*attempt)}
			p.found[pk] = f
		}
		if k.Announced {
			f.announced = now
		}
		peer := p.device.LookupPeer(pk)
		if peer == nil {
			if p.listedOnly || !k.Announced || p.device.graph.HasSuperRoutes() { // the supernode decides
				continue
			}
			var err error
			if peer, err = p.add(pk, k.ID, now); err != nil {
				if err.Error() != f.lastError {
					f.lastError = err.Error()
					p.device.log.Errorf("Can't add node %v: %v", k.ID.ToString(), err)
				}
				continue
			}
			f.automatic = true
		}
		addrs := make(map[conn.UplinkID][]netip.AddrPort)
		for _, e := range k.Endpoints {
			if !slices.Contains(addrs[e.Uplink], e.Addr) {
				addrs[e.Uplink] = append(addrs[e.Uplink], e.Addr)
			}
		}
		for uplink, list := range addrs {
			slices.SortFunc(list, netip.AddrPort.Compare)
			a := f.uplinks[uplink]
			if a == nil || !slices.Equal(a.addrs, list) {
				a = &attempt{addrs: list, wait: max(mtypes.S2TD(p.device.EdgeConfig.DynamicRoute.ConnNextTry), minConnNextTry), at: now}
				if bytes.Compare(p.device.publicKey[:], pk[:]) > 0 {
					a.at = now.Add(secondTryDelay)
				}
				f.uplinks[uplink] = a
			}
			if now.Before(a.at) {
				continue
			}
			if !peer.tryEndpoint(uplink, a.addrs[a.next%len(a.addrs)]) {
				continue
			}
			a.at = now.Add(a.wait)
			if a.next++; a.next%len(a.addrs) == 0 {
				a.wait = min(a.wait*2, maxConnNextTry)
			}
		}
	}
	for pk, f := range p.found {
		peer := p.device.LookupPeer(pk)
		if peer != nil && peer.IsPeerAlive() {
			f.announced = now
		}
		if now.Sub(f.announced) > forgetPeerAfter {
			if peer != nil && f.automatic {
				p.device.removePeer(peer)
			}
			delete(p.found, pk)
		}
	}
}

// add adds a new peer. It takes the place of a dead one which was found with the same ID.
func (p *p2p) add(pk NoisePublicKey, id mtypes.Vertex, now time.Time) (*Peer, error) {
	if old := p.device.lookupPeerByID(id); old != nil {
		f := p.found[old.PublicKey]
		if f == nil || !f.automatic || old.IsPeerAlive() || now.Sub(f.announced) < mtypes.S2TD(p.device.EdgeConfig.DynamicRoute.PeerAliveTimeout) {
			return nil, errors.New("another node has the same NodeID")
		}
		p.device.removePeer(old)
	}
	return p.device.NewPeer(pk, id, false, 0)
}

// liveEndpoints returns the address which every uplink of the peer has now.
func (peer *Peer) liveEndpoints() map[conn.UplinkID]netip.AddrPort {
	ret := make(map[conn.UplinkID]netip.AddrPort)
	last := make(map[conn.UplinkID]time.Time)
	for _, link := range peer.getLinks() {
		t := link.wg.LastReceived()
		if !link.usable() || t.Before(last[link.Remote]) {
			continue
		}
		addr, err := netip.ParseAddrPort(link.dst())
		if err != nil || addr.Addr().IsLinkLocalUnicast() {
			continue
		}
		ret[link.Remote], last[link.Remote] = addr, t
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
