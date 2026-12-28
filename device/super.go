/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/control"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const (
	maxControlObject   = 1 << 23
	fastHelloInterval  = time.Second // if there was no answer
	fastHellos         = 5
	localAddrsInterval = 10 * time.Second
	minResolveInterval = 10 * time.Second
	maxLocalAddrs      = 4 // for each uplink
)

// superClient is the connection of an edge with all its supernodes. Each of them knows all edges and
// calculates the routes for the whole network. All edges have to use the same supernode, see better.
type superClient struct {
	mesh    *mesh
	version [2]uint8
	wake    chan struct{}

	mu     sync.RWMutex
	byPeer map[*Peer]*supernode

	// The rest is only used by run.
	all     []*supernode
	members map[NoisePublicKey]*member // nodes that all supernodes know together
	usable  []*supernode               // the available ones, best first
	inUse   *supernode                 // nil if none is available
	params  *control.Params
	report  linkstate.Report
	local   []control.Endpoint
	localAt time.Time
	exited  bool

	gathering atomic.Bool
	gathered  atomic.Pointer[[]control.Endpoint] // result of localEndpoints
}

// supernode is what an edge knows about a supernode.
type supernode struct {
	peer    *Peer
	session *control.Session

	mu  sync.Mutex
	err error // incompatible version

	// The rest is only used by superClient.run.
	started    time.Time
	hello      time.Time // when the last one was sent
	hellos     int       // without answer
	resolve    time.Time
	resolveIn  time.Duration
	params     *control.Params
	peers      *control.Peers
	psks       control.PSKs
	routes     mtypes.NextHopTable
	status     control.Status
	heard      time.Time
	rejected   string // the reason
	complained bool   // about different keys
}

type member struct {
	id        mtypes.Vertex
	psk       NoisePresharedKey
	endpoints endpoints
}

func newSuperClient(m *mesh, version [2]uint8) *superClient {
	return &superClient{mesh: m, version: version, wake: make(chan struct{}, 1), byPeer: make(map[*Peer]*supernode)}
}

// AddSupernode connects this edge with a supernode.
func (device *Device) AddSupernode(info *mtypes.SupernodeInfo, af conn.EnabledAf) error {
	pk, err := Str2PubKey(info.PubKey)
	if err != nil {
		return fmt.Errorf("PubKey: %w", err)
	}
	psk, err := Str2PSKey(info.PSKey)
	if err != nil {
		return fmt.Errorf("PSKey: %w", err)
	}
	table, err := info.Endpoints.ByUplink()
	if err != nil {
		return err
	}
	if len(table) == 0 && info.EndPoint == "" {
		return errors.New("the supernode has no EndPoint")
	}
	peer, err := device.NewPeer(pk, mtypes.NodeID_SuperNode, true, 0)
	if err != nil {
		return err
	}
	peer.SetPSK(psk)
	if len(table) > 0 {
		err = peer.SetEndpoints(table, true)
	} else {
		err = peer.SetEndpointFromConnURL(info.EndPoint, af, true)
	}
	if err != nil {
		device.log.Errorf("Supernode %v: %v", pk.ToString(), err) // tries again later
	}
	c := device.mesh.super
	session := control.NewSession(c.version, maxControlObject, control.KindParams, control.KindPeers, control.KindPSKs, control.KindRoutes)
	session.SetStatus(control.Status{Node: device.ID})
	s := &supernode{
		peer:      peer,
		session:   session,
		started:   time.Now(),
		resolveIn: minResolveInterval,
	}
	c.mu.Lock()
	c.byPeer[peer] = s
	c.mu.Unlock()
	c.all = append(c.all, s)
	return nil
}

func (c *superClient) receive(peer *Peer, msg []byte, reply func([]byte)) error {
	c.mu.RLock()
	s := c.byPeer[peer]
	c.mu.RUnlock()
	if s == nil {
		return nil
	}
	replies, err := s.session.Receive(msg, time.Now())
	for _, r := range replies {
		reply(r)
	}
	var version control.VersionError
	if incompatible := errors.As(err, &version); incompatible || err == nil {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		err = nil // run logs it once
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return err
}

func (s *supernode) name() string {
	return fmt.Sprintf("supernode %v (%v)", s.peer.PublicKey.ToString()[:8], s.peer.endpoint())
}

// run talks with the supernodes. It returns true if the nodes or their endpoints have changed.
func (c *superClient) run(now time.Time) (changed bool) {
	c.updateReport(now)
	for _, s := range c.all {
		c.sendHello(s, now)
		for _, msg := range s.session.Tick(now) {
			s.peer.sendControl(nil, msg)
		}
		changed = c.takeObjects(s) || changed
		c.checkStatus(s)
	}
	return c.choose(now, changed)
}

// updateReport offers the measurements of this node to all supernodes.
func (c *superClient) updateReport(now time.Time) {
	r := c.mesh.engine.Report()
	if r.Clock == 0 {
		return // it has not started yet
	}
	if now.Sub(c.localAt) >= localAddrsInterval && c.gathering.CompareAndSwap(false, true) {
		c.localAt = now
		go func() { // DNS may be slow
			list := c.mesh.device.localEndpoints()
			c.gathered.Store(&list)
			c.gathering.Store(false)
		}()
	}
	local := c.local
	if list := c.gathered.Load(); list != nil {
		local = *list
	}
	if c.report.Clock != 0 && r.Equal(&c.report) && slices.Equal(local, c.local) {
		return
	}
	c.report, c.local = r, local
	o, err := control.NewObject(control.Report{Report: r, Local: local})
	if err != nil {
		c.mesh.device.log.Errorf("Report: %v", err)
		return
	}
	for _, s := range c.all {
		s.session.Offer(control.KindReport, o)
	}
}

// sendHello uses all links, so that the supernode learns the address of every uplink.
func (c *superClient) sendHello(s *supernode, now time.Time) {
	interval := c.mesh.params(s.params).HelloInterval
	interval = min(interval, c.timeout(s)/3)
	if s.heard.Before(s.hello) && s.hellos < fastHellos {
		interval = min(interval, fastHelloInterval)
	}
	if now.Sub(s.hello) < interval {
		return
	}
	if s.heard.Before(s.hello) {
		s.hellos++
	} else {
		s.hellos = 0
	}
	s.hello = now
	msg := s.session.Hello()
	for _, link := range s.peer.getLinks() {
		if link.wg.Endpoint() != nil {
			s.peer.sendControl(link, msg)
		}
	}
	// Its address may have changed, or the DNS server wasn't available before.
	last := s.heard
	if last.IsZero() {
		last = s.started
	}
	if now.Sub(last) < minResolveInterval {
		s.resolve, s.resolveIn = now, minResolveInterval
	} else if now.Sub(s.resolve) >= s.resolveIn {
		s.resolve = now
		s.resolveIn = min(s.resolveIn*2, maxConnNextTry)
		go s.peer.resetEndpoints()
	}
}

// timeout returns after which time without an answer the supernode is considered dead.
func (c *superClient) timeout(s *supernode) time.Duration {
	if t := mtypes.S2TD(c.mesh.device.EdgeConfig.DynamicRoute.SuperNode.SuperNodeInfoTimeout); t > 0 {
		return t
	}
	return max(c.mesh.params(s.params).DeadInterval, minConnNextTry)
}

// takeObjects processes what has arrived from the supernode.
func (c *superClient) takeObjects(s *supernode) (changed bool) {
	log := c.mesh.device.log
	take := func(kind control.Kind, to any) bool {
		data, ok := s.session.Take(kind)
		if !ok {
			return false
		}
		if err := json.Unmarshal(data, to); err != nil {
			log.Errorf("%v from %v: %v", kind, s.name(), err)
			return false
		}
		return true
	}
	var params control.Params
	if take(control.KindParams, &params) {
		if params.PeerAliveTimeout <= 0 || params.SendPingInterval <= 0 {
			log.Errorf("Invalid parameters from %v, please check its config: %+v", s.name(), params)
		} else {
			s.params, changed = &params, true
		}
	}
	var peers control.Peers
	if take(control.KindPeers, &peers) {
		s.peers, changed = &peers, true
	}
	var psks control.PSKs
	if take(control.KindPSKs, &psks) {
		s.psks, changed = psks, true
	}
	var routes control.Routes
	if take(control.KindRoutes, &routes) {
		if table, err := routes.Table(); err != nil {
			log.Errorf("Routes from %v: %v", s.name(), err)
		} else {
			s.routes, changed = table, true
		}
	}
	return
}

// checkStatus stops this edge if no supernode wants it.
func (c *superClient) checkStatus(s *supernode) {
	s.status, s.heard = s.session.Remote()
	reason, code := s.status.Error, s.status.Code
	s.mu.Lock()
	if s.err != nil {
		reason, code = s.err.Error(), int(syscall.ENOSYS)
	}
	s.mu.Unlock()
	if reason == s.rejected {
		return
	}
	s.rejected = reason
	if reason == "" {
		return
	}
	c.mesh.device.log.Errorf("Rejected by %v: %v", s.name(), reason)
	for _, other := range c.all {
		if other.rejected == "" {
			return
		}
	}
	if !c.exited {
		c.exited = true
		c.mesh.device.exit(code)
	}
}

func (c *superClient) available(s *supernode, now time.Time) bool {
	return s.rejected == "" && s.params != nil && s.peers != nil && s.routes != nil &&
		(!s.peers.UsePSK || s.psks != nil) && now.Sub(s.heard) < c.timeout(s)
}

// better reports whether a is to be used instead of b. It must not depend on anything that is
// different at another edge.
func (a *supernode) better(b *supernode) bool {
	if a.status.Edges != b.status.Edges {
		return a.status.Edges > b.status.Edges // it knows more
	}
	if a.status.Since != b.status.Since {
		return a.status.Since < b.status.Since // more stable
	}
	return bytes.Compare(a.peer.PublicKey[:], b.peer.PublicKey[:]) < 0
}

// choose selects the supernode whose routes and parameters are used.
func (c *superClient) choose(now time.Time, changed bool) bool {
	var list []*supernode
	for _, s := range c.all {
		if c.available(s, now) {
			list = append(list, s)
		}
	}
	slices.SortFunc(list, func(a, b *supernode) int {
		if a.better(b) {
			return -1
		}
		return 1
	})
	for _, s := range list {
		if !slices.Contains(c.usable, s) {
			changed = true // it may know more nodes
		}
	}
	c.usable = list
	var best *supernode
	if len(list) > 0 {
		best = list[0]
	}
	if best == c.inUse && !changed {
		return false
	}
	if best != c.inUse {
		if best == nil {
			c.mesh.device.log.Errorf("No supernode is available")
		} else if c.mesh.device.LogLevel.LogInternal {
			fmt.Printf("Internal: use %v\n", best.name())
		}
	}
	c.inUse = best
	var params *control.Params
	if best != nil {
		params = best.params
		c.updateMembers(list)
	} else if c.mesh.p2p {
		c.members = nil // the other edges decide now
	} else {
		return true // keep everything
	}
	if c.params != params {
		c.params = params
		c.mesh.setParams(params)
	}
	return true
}

// updateMembers combines the lists of all supernodes, as an edge may only have a connection with some
// of them. In case of a conflict the first one is right. Then it removes the peers which are not in the list.
func (c *superClient) updateMembers(list []*supernode) {
	device := c.mesh.device
	own := make(map[netip.Addr]bool) // external addresses of this node
	for _, s := range list {
		for _, p := range s.peers.Peers {
			if p.PubKey == device.publicKey.ToString() {
				for _, e := range p.Endpoints {
					if !e.Local {
						own[e.Addr.Addr()] = true
					}
				}
			}
		}
	}
	members := make(map[NoisePublicKey]*member)
	ids := make(map[mtypes.Vertex]bool)
	for _, s := range list {
		for _, p := range s.peers.Peers {
			pk, err := Str2PubKey(p.PubKey)
			if err != nil || pk == device.publicKey {
				continue
			}
			var psk NoisePresharedKey
			if s.peers.UsePSK {
				if psk, err = Str2PSKey(s.psks[p.ID]); err != nil || psk == (NoisePresharedKey{}) {
					continue // it will arrive soon
				}
			}
			m := members[pk]
			if m == nil && !ids[p.ID] {
				m = &member{id: p.ID, psk: psk, endpoints: make(endpoints)}
				members[pk] = m
				ids[p.ID] = true
			}
			if m == nil || m.id != p.ID {
				continue
			}
			if m.psk != psk && !s.complained {
				s.complained = true
				device.log.Errorf("%v and %v give different preshared keys to the edges. UsePSKForInterEdge and PSKSecret have to be the same", list[0].name(), s.name())
			}
			m.addEndpoints(p.Endpoints, own, device.EdgeConfig.DynamicRoute.SuperNode.SkipLocalIP)
		}
	}
	c.members = members
	for _, peer := range device.edgePeers() {
		m := members[peer.PublicKey]
		if m == nil || m.id != peer.ID {
			device.removePeer(peer)
			delete(c.mesh.found, peer.PublicKey)
		} else if peer.getPSK() != m.psk {
			peer.SetPSK(m.psk)
		}
	}
}

// addEndpoints adds what a supernode knows. If both nodes are behind the same NAT, their local
// addresses are first.
func (m *member) addEndpoints(list []control.Endpoint, own map[netip.Addr]bool, skipLocal bool) {
	localFirst := false
	for _, e := range list {
		localFirst = localFirst || (!e.Local && own[e.Addr.Addr()])
	}
	for _, local := range []bool{localFirst, !localFirst} {
		for _, e := range list {
			if e.Local == local && !(local && skipLocal) && e.Uplink.Valid() && e.Addr.IsValid() && e.Addr.Addr().Is6() == e.Uplink.IsIPv6() {
				m.endpoints.add(e.Uplink, e.Addr)
			}
		}
	}
}

// localEndpoints returns the local addresses of this node, for others in the same network.
func (device *Device) localEndpoints() (list []control.Endpoint) {
	config := &device.EdgeConfig.DynamicRoute.SuperNode
	add := func(uplink conn.UplinkID, addr netip.AddrPort) {
		e := control.Endpoint{Uplink: uplink, Addr: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), Local: true}
		if !slices.Contains(list, e) {
			list = append(list, e)
		}
	}
	for _, url := range config.AdditionalLocalIP {
		found := false
		for _, ipv6 := range []bool{false, true} {
			uplink := conn.NewUplinkID(ipv6, 1)
			if addr, err := resolve(url, uplink); err == nil {
				add(uplink, addr)
				found = true
			}
		}
		if !found {
			device.log.Errorf("AdditionalLocalIP: can't resolve %v", url)
		}
	}
	if config.SkipLocalIP {
		return
	}
	for _, uplink := range device.bind.Uplinks() {
		port := device.bind.UplinkPort(uplink)
		if port == 0 {
			continue
		}
		addrs := device.bind.FixedAddrs(uplink)
		if addrs == nil {
			addrs = device.usedAddrs(uplink)
		}
		for _, addr := range addrs[:min(len(addrs), maxLocalAddrs)] {
			if !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
				add(uplink, netip.AddrPortFrom(addr, port))
			}
		}
	}
	return
}

// usedAddrs returns the local addresses that the system chooses for connections with the supernodes.
func (device *Device) usedAddrs(uplink conn.UplinkID) (addrs []netip.Addr) {
	for _, peer := range device.superPeers() {
		for _, link := range peer.getLinks() {
			if link.Local != uplink || link.dst() == "" {
				continue
			}
			c, err := net.Dial("udp", link.dst())
			if err != nil {
				continue
			}
			addr := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
			c.Close()
			if !slices.Contains(addrs, addr) {
				addrs = append(addrs, addr)
			}
		}
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return
}
