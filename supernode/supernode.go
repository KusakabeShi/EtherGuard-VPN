/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

// Package supernode tells edges about each other and calculates the routes between them. It never
// sees their traffic. There may be several supernodes for a network, which don't know each other.
package supernode

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/control"
	"github.com/KusakabeSi/EtherGuard-VPN/device"
	"github.com/KusakabeSi/EtherGuard-VPN/linkstate"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const (
	tickInterval     = 100 * time.Millisecond
	minTickInterval  = 10 * time.Millisecond // tick processes the messages of all edges at once
	refreshInterval  = time.Second           // of the endpoints and the status
	minRouteInterval = 200 * time.Millisecond
	maxReport        = 1 << 20
	maxLocal         = 32
	// Edges which have routes already keep them after a restart of the supernode, until it knows all
	// nodes again.
	learnTime = 20 * time.Second
	// The endpoints of a dead edge are kept for this time. Maybe only the supernode can't reach it.
	keepEndpoints = 10 * time.Minute
	// A removed edge is told about it for this time.
	goodbyeTime = time.Second
)

// Server is a supernode.
type Server struct {
	configPath string
	template   mtypes.EdgeConfig
	version    [2]uint8
	log        *device.Logger
	device     *device.Device
	publicKey  device.NoisePublicKey
	pskSecret  []byte
	started    time.Time
	wake       chan struct{}

	mu      sync.Mutex // protects everything below, and the fields of edge
	config  *mtypes.SuperConfig
	edges   map[mtypes.Vertex]*edge
	leaving map[*edge]time.Time
	alive   int
	since   time.Time // when alive changed
	peers   *control.Object
	refresh time.Time // the next one

	routesDirty bool
	nextRoutes  time.Time
	complete    bool // all nodes that are mentioned have sent a report
	routes      *control.Object
	result      result

	byPeer sync.Map // *device.Peer -> *edge

	saving  sync.Mutex // locked before mu
	unsaved []byte     // content of the config file
}

type edge struct {
	info    mtypes.SuperPeerInfo
	key     device.NoisePublicKey
	peer    *device.Peer
	session *control.Session

	alive     bool
	seen      time.Time
	routed    bool            // got routes since the start of this supernode
	report    *control.Report // nil if there is none
	endpoints map[conn.UplinkID]*endpoint
	external  netip.Addr // from ExternalIP

	mu         sync.Mutex
	complained time.Time // about a wrong version
}

type endpoint struct {
	addrs []netip.AddrPort
	seen  time.Time
}

// result is the last calculation, for the management API.
type result struct {
	table   mtypes.NextHopTable
	links   map[mtypes.Vertex]map[mtypes.Vertex]linkstate.Link
	reports map[mtypes.Vertex]*linkstate.Report
}

// New returns a supernode. template is the config which the management API returns for new edges.
func New(config *mtypes.SuperConfig, configPath string, template mtypes.EdgeConfig, logger *device.Logger, version string) (*Server, error) {
	if err := config.Check(); err != nil {
		return nil, err
	}
	if config.PeerAliveTimeout <= 0 {
		return nil, fmt.Errorf("PeerAliveTimeout must > 0 : %v", config.PeerAliveTimeout)
	}
	if config.SendPingInterval <= 0 || config.SendPingInterval >= config.PeerAliveTimeout {
		return nil, fmt.Errorf("SendPingInterval must > 0 and < PeerAliveTimeout : %v", config.SendPingInterval)
	}
	if config.GraphRecalculateSetting.StaticMode {
		if err := checkNhTable(config.NextHopTable, config.Peers); err != nil {
			return nil, err
		}
	}
	key, err := device.Str2PriKey(config.PrivKey)
	if err != nil || config.PrivKey == "" {
		return nil, fmt.Errorf("PrivKey: %w", errors.Join(err, errors.New("invalid key")))
	}
	uplinks, err := config.GetUplinks()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	s := &Server{
		configPath: configPath, template: template, log: logger, config: config, publicKey: key.PublicKey(),
		started: now, since: now, wake: make(chan struct{}, 1), routesDirty: true,
		edges: make(map[mtypes.Vertex]*edge), leaving: make(map[*edge]time.Time),
	}
	s.version, _ = mtypes.ParseVersion(version)
	s.pskSecret = []byte(config.PSKSecret)
	if config.PSKSecret == "" {
		sum := sha256.Sum256(append([]byte("EtherGuard PSKSecret\x00"), key[:]...))
		s.pskSecret = sum[:]
	}
	s.device, err = device.NewSuper(conn.NewMultiBind(uplinks, uint16(config.ListenPort)), logger, config, s.receive)
	if err != nil {
		return nil, err
	}
	if err := s.device.SetPrivateKey(key); err != nil {
		s.device.Close()
		return nil, err
	}
	for _, info := range config.Peers {
		if err := s.add(info); err != nil {
			s.device.Close()
			return nil, fmt.Errorf("peer %v: %w", info.NodeID.ToString(), err)
		}
	}
	return s, nil
}

// Device returns the device which has the connections with the edges.
func (s *Server) Device() *device.Device { return s.device }

func (s *Server) Close() { s.device.Close() }

// Start starts the background loops.
func (s *Server) Start() {
	s.device.Start()
	go s.run()
}

// add adds an edge. s.mu must be locked, except in New.
func (s *Server) add(info mtypes.SuperPeerInfo) error {
	key, err := device.Str2PubKey(info.PubKey)
	if err != nil {
		return fmt.Errorf("PubKey: %w", err)
	}
	psk, err := device.Str2PSKey(info.PSKey)
	if err != nil {
		return fmt.Errorf("PSKey: %w", err)
	}
	endpoints, err := info.Endpoints.ByUplink()
	if err != nil {
		return err
	}
	for old := range s.leaving {
		if old.key == key {
			s.forget(old)
		}
	}
	peer, err := s.device.NewPeer(key, info.NodeID, false, 0)
	if err != nil {
		return err
	}
	peer.SetPSK(psk)
	if len(endpoints) > 0 {
		err = peer.SetEndpoints(endpoints, true)
	} else if info.EndPoint != "" {
		err = peer.SetEndpointFromConnURL(info.EndPoint, conn.EnabledAf46, true)
	}
	if err != nil {
		s.log.Errorf("Endpoint of node %v: %v", info.NodeID.ToString(), err) // tries again later
	}
	e := &edge{info: info, key: key, peer: peer, endpoints: make(map[conn.UplinkID]*endpoint), session: control.NewSession(s.version, maxReport, control.KindReport)}
	e.session.Reject = func(remote control.Status) (string, int) {
		if remote.Node == info.NodeID {
			return "", 0
		}
		return fmt.Sprintf("Your nodeID: %v is not match with registered nodeID: %v", remote.Node.ToString(), info.NodeID.ToString()), int(syscall.EPERM)
	}
	if info.ExternalIP != "" {
		ip, err := net.ResolveIPAddr("ip", info.ExternalIP)
		if err != nil {
			s.log.Errorf("ExternalIP of node %v: %v", info.NodeID.ToString(), err)
		} else {
			addr, _ := netip.AddrFromSlice(ip.IP)
			e.external = addr.Unmap()
		}
	}
	s.edges[info.NodeID] = e
	s.byPeer.Store(peer, e)
	s.offerParams(e)
	s.membersChanged()
	return nil
}

// remove removes an edge, after telling it.
func (s *Server) remove(id mtypes.Vertex) {
	e := s.edges[id]
	delete(s.edges, id)
	e.session.SetStatus(control.Status{Error: "You've been removed from supernode."})
	s.leaving[e] = time.Now().Add(goodbyeTime)
	s.membersChanged()
}

func (s *Server) forget(e *edge) {
	delete(s.leaving, e)
	s.byPeer.Delete(e.peer)
	s.device.RemovePeer(e.key)
}

func (s *Server) membersChanged() {
	s.refresh = time.Time{}
	s.routesDirty = true
	for _, e := range s.edges {
		s.offerPSKs(e)
	}
}

func (s *Server) offer(e *edge, kind control.Kind, content any) {
	o, err := control.NewObject(content)
	if err != nil {
		s.log.Errorf("%v: %v", kind, err)
		return
	}
	e.session.Offer(kind, o)
}

func (s *Server) offerParams(e *edge) {
	graph := &s.config.GraphRecalculateSetting
	s.offer(e, control.KindParams, control.Params{
		SendPingInterval:          s.config.SendPingInterval,
		PeerAliveTimeout:          s.config.PeerAliveTimeout,
		DampingFilterRadius:       s.config.DampingFilterRadius,
		AdditionalCost:            e.info.AdditionalCost,
		JitterTolerance:           graph.JitterTolerance,
		JitterToleranceMultiplier: graph.JitterToleranceMultiplier,
		RecalculateCoolDown:       graph.RecalculateCoolDown,
	})
}

func (s *Server) offerPSKs(e *edge) {
	if !s.config.UsePSKForInterEdge {
		return
	}
	psks := make(control.PSKs, len(s.edges))
	for id, other := range s.edges {
		if other != e {
			psks[id] = s.psk(e.key, other.key).ToString()
		}
	}
	s.offer(e, control.KindPSKs, psks)
}

// psk returns the preshared key for the connection of two edges. All supernodes with the same
// secret give the same one, also after a restart.
func (s *Server) psk(a, b device.NoisePublicKey) device.NoisePresharedKey {
	if slices.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	mac := hmac.New(sha256.New, s.pskSecret)
	mac.Write(a[:])
	mac.Write(b[:])
	return device.NoisePresharedKey(mac.Sum(nil))
}

func (s *Server) receive(peer *device.Peer, msg []byte, reply func([]byte)) error {
	v, ok := s.byPeer.Load(peer)
	if !ok {
		return nil
	}
	e := v.(*edge)
	replies, err := e.session.Receive(msg, time.Now())
	for _, r := range replies {
		reply(r)
	}
	var version control.VersionError
	if errors.As(err, &version) {
		reply(e.session.Hello()) // so that the edge finds out
		e.mu.Lock()
		defer e.mu.Unlock()
		if time.Since(e.complained) < time.Minute {
			return nil
		}
		e.complained = time.Now()
		return err
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return err
}

func (s *Server) run() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-s.wake:
		}
		if !s.tick(time.Now()) {
			return
		}
		time.Sleep(minTickInterval)
	}
}

func (s *Server) tick(now time.Time) bool {
	s.mu.Lock()
	for _, e := range s.edges {
		s.update(e, now)
	}
	if !now.Before(s.refresh) {
		s.refresh = now.Add(refreshInterval)
		s.updateStatus(now)
		s.updatePeers(now)
	}
	var reports map[mtypes.Vertex]*linkstate.Report
	if s.routesDirty && !now.Before(s.nextRoutes) {
		s.routesDirty = false
		reports = s.collectReports()
	}
	s.mu.Unlock()

	if reports != nil {
		s.updateRoutes(reports)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.edges {
		if s.routes != nil && e.alive && (e.routed || s.complete || now.Sub(s.started) > learnTime || !e.session.RemoteHas(control.KindRoutes)) {
			e.routed = true
			e.session.Offer(control.KindRoutes, s.routes)
		}
		send(e, e.session.Tick(now))
	}
	for e, until := range s.leaving {
		send(e, [][]byte{e.session.Hello()})
		if now.After(until) {
			s.forget(e)
		}
	}
	return s.device.IsOpen()
}

func send(e *edge, msgs [][]byte) {
	for _, msg := range msgs {
		e.peer.SendControl(msg)
	}
}

func (s *Server) aliveTimeout() time.Duration { return mtypes.S2TD(s.config.PeerAliveTimeout) }

// update processes what has arrived from an edge.
func (s *Server) update(e *edge, now time.Time) {
	status, heard := e.session.Remote()
	alive := !heard.IsZero() && now.Sub(heard) < s.aliveTimeout() && status.Node == e.info.NodeID
	e.seen = heard
	if alive != e.alive {
		e.alive = alive
		s.routesDirty, s.complete = true, false
		if s.config.LogLevel.LogInternal {
			fmt.Printf("Internal: Node %v connected: %v\n", e.info.NodeID.ToString(), alive)
		}
	}
	data, ok := e.session.Take(control.KindReport)
	if !ok {
		return
	}
	var r control.Report
	err := json.Unmarshal(data, &r)
	if err == nil && (!r.Valid() || len(r.Links) > len(s.edges)+maxLocal) {
		err = errors.New("invalid values")
	}
	if err != nil {
		s.log.Errorf("Report from node %v: %v", e.info.NodeID.ToString(), err)
		return
	}
	r.Local = r.Local[:min(len(r.Local), maxLocal)]
	if e.report == nil || !slices.Equal(e.report.Local, r.Local) {
		s.refresh = time.Time{}
	}
	e.report = &r
	s.routesDirty = true
}

func (s *Server) updateStatus(now time.Time) {
	alive := 0
	for _, e := range s.edges {
		if e.alive {
			alive++
		}
	}
	if alive != s.alive {
		s.alive, s.since = alive, now
	}
	for _, e := range s.edges {
		e.session.SetStatus(control.Status{Node: mtypes.NodeID_SuperNode, Edges: s.alive, Since: s.since.UnixMilli()})
	}
}

// updatePeers offers the list of all edges with their endpoints.
func (s *Server) updatePeers(now time.Time) {
	list := control.Peers{UsePSK: s.config.UsePSKForInterEdge, Peers: []control.Peer{}}
	for _, info := range s.config.Peers {
		e := s.edges[info.NodeID]
		if e == nil {
			continue
		}
		if e.alive {
			for uplink, addrs := range e.peer.LiveEndpoints() {
				if e.external.IsValid() && uplink.ISP() == 1 && uplink.IsIPv6() == e.external.Is6() {
					for i := range addrs {
						addrs[i] = netip.AddrPortFrom(e.external, addrs[i].Port())
					}
				}
				e.endpoints[uplink] = &endpoint{addrs, now}
			}
		}
		p := control.Peer{ID: info.NodeID, PubKey: info.PubKey}
		var uplinks []conn.UplinkID
		for uplink, ep := range e.endpoints {
			if now.Sub(ep.seen) > keepEndpoints {
				delete(e.endpoints, uplink)
				continue
			}
			uplinks = append(uplinks, uplink)
		}
		slices.Sort(uplinks)
		for _, uplink := range uplinks {
			for _, addr := range e.endpoints[uplink].addrs {
				p.Endpoints = append(p.Endpoints, control.Endpoint{Uplink: uplink, Addr: addr})
			}
		}
		if e.report != nil && len(uplinks) > 0 && !e.info.SkipLocalIP {
			for _, local := range e.report.Local {
				external := control.Endpoint{Uplink: local.Uplink, Addr: local.Addr}
				if !slices.Contains(p.Endpoints, external) {
					local.Local = true
					p.Endpoints = append(p.Endpoints, local)
				}
			}
		}
		list.Peers = append(list.Peers, p)
	}
	o, err := control.NewObject(list)
	if err != nil {
		s.log.Errorf("Peers: %v", err)
		return
	}
	if !o.Equal(s.peers) {
		s.peers = o
	}
	for _, e := range s.edges {
		e.session.Offer(control.KindPeers, s.peers)
	}
}

func (s *Server) collectReports() map[mtypes.Vertex]*linkstate.Report {
	reports := make(map[mtypes.Vertex]*linkstate.Report)
	costs := make(map[mtypes.Vertex]int64)
	s.complete = true
	for id, e := range s.edges {
		costs[id] = int64(max(e.info.AdditionalCost, 0) * 1000)
		if e.alive && e.report != nil {
			reports[id] = &e.report.Report
		} else if e.alive {
			s.complete = false
		}
	}
	for _, r := range reports {
		for _, k := range r.Links {
			if _, known := costs[k.To]; known && reports[k.To] == nil {
				s.complete = false
			}
		}
	}
	linkstate.AddMissing(reports, costs)
	if manual := s.config.GraphRecalculateSetting.ManualLatency; len(manual) > 0 {
		for id, r := range reports {
			reports[id] = r.Override(func(to mtypes.Vertex) (time.Duration, bool) {
				ms, ok := manual.Lookup(id, to)
				return mtypes.S2TD(ms / 1000), ok
			})
		}
	}
	return reports
}

// updateRoutes calculates the routes. It may take long, so it is called without the lock.
func (s *Server) updateRoutes(reports map[mtypes.Vertex]*linkstate.Report) {
	begin := time.Now()
	res := result{reports: reports}
	res.table, res.links = linkstate.Routes(reports)
	s.mu.Lock()
	if s.config.GraphRecalculateSetting.StaticMode {
		res.table = s.config.NextHopTable
	}
	s.mu.Unlock()
	o, err := control.NewObject(control.NewRoutes(res.table))
	if err != nil {
		s.log.Errorf("Routes: %v", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.config.LogLevel.LogInternal && !o.Equal(s.routes) {
		fmt.Printf("Internal: new routes: %v\n", res.table)
	}
	s.routes, s.result = o, res
	s.nextRoutes = time.Now().Add(max(minRouteInterval, 10*time.Since(begin)))
}

func checkNhTable(table mtypes.NextHopTable, peers []mtypes.SuperPeerInfo) error {
	ids := make(map[mtypes.Vertex]bool, len(peers))
	for _, p := range peers {
		ids[p.NodeID] = true
	}
	for src := range ids {
		if _, ok := table[src]; !ok {
			return fmt.Errorf("NextHopTable[%v] not found", src)
		}
		for dst := range ids {
			if src == dst {
				continue
			}
			next, ok := table[src][dst]
			if !ok {
				return fmt.Errorf("NextHopTable[%v][%v] not found", src, dst)
			}
			if !ids[next] {
				return fmt.Errorf("NextHopTable[%v][%v]=%v which is not in the peer list", src, dst, next)
			}
		}
	}
	return nil
}
