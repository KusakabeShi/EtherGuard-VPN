/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package supernode

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/device"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
	yaml "gopkg.in/yaml.v2"
)

type testTap struct {
	in, out chan []byte
	events  chan tap.Event
	closed  chan struct{}
	once    sync.Once
}

func (t *testTap) Read(buf []byte, offset int) (int, error) {
	select {
	case p := <-t.in:
		return copy(buf[offset:], p), nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}
func (t *testTap) Write(buf []byte, offset int) (int, error) {
	select {
	case t.out <- append([]byte(nil), buf[offset:]...):
	default:
	}
	return len(buf) - offset, nil
}
func (t *testTap) Flush() error           { return nil }
func (t *testTap) MTU() (int, error)      { return device.DefaultMTU, nil }
func (t *testTap) Name() (string, error)  { return "test", nil }
func (t *testTap) Events() chan tap.Event { return t.events }
func (t *testTap) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}

type testEdge struct {
	*device.Device
	tap       *testTap
	graph     *path.IG
	id        mtypes.Vertex
	priv, pub string
	isps      []uint8
	p2p       bool
}

func newTestEdge(id mtypes.Vertex, isps ...uint8) *testEdge {
	priv, pub := device.RandomKeyPair()
	return &testEdge{id: id, priv: priv.ToString(), pub: pub.ToString(), isps: isps}
}

func (e *testEdge) start(t *testing.T, version string, supers ...*Server) {
	t.Helper()
	config := &mtypes.EdgeConfig{NodeID: e.id, DefaultTTL: 10}
	config.DynamicRoute.PeerAliveTimeout = 3
	config.DynamicRoute.SendPingInterval = 1
	config.DynamicRoute.SuperNode.UseSuperNode = true
	config.DynamicRoute.SuperNode.SuperNodeInfoTimeout = 3
	config.DynamicRoute.P2P.UseP2P = e.p2p
	e.graph = path.NewGraph(mtypes.NTPInfo{}, mtypes.LoggerInfo{})
	e.tap = &testTap{in: make(chan []byte), out: make(chan []byte, 100), events: make(chan tap.Event, 1), closed: make(chan struct{})}
	e.tap.events <- tap.EventUp
	var list []conn.Uplink
	for _, isp := range e.isps {
		list = append(list, conn.Uplink{ID: conn.NewUplinkID(false, isp), Bind: netip.AddrFrom4([4]byte{127, 0, 0, 1})})
	}
	var err error
	e.Device, err = device.NewEdge(e.tap, conn.NewMultiBind(list, 0), device.NewLogger(device.LogLevelSilent, ""), e.graph, "", config, version)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	key, _ := device.Str2PriKey(e.priv)
	if err := e.SetPrivateKey(key); err != nil {
		t.Fatal(err)
	}
	for _, s := range supers {
		info := mtypes.SupernodeInfo{PubKey: s.publicKey.ToString(), EndPoint: fmt.Sprintf("127.0.0.1:%d", s.config.ListenPort)}
		if err := e.AddSupernode(&info, conn.EnabledAf4); err != nil {
			t.Fatal(err)
		}
	}
	e.Start()
	n := networkOf(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.edges = append(n.edges, e)
}

var lastPort atomic.Int32

func init() { lastPort.Store(10000 + rand.Int32N(20000)) }

// freePort returns a port below those that the system gives to other sockets, so nobody takes it meanwhile.
func freePort(t *testing.T) int {
	for range 100 {
		port := int(lastPort.Add(1))
		if c, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port)); err == nil {
			c.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// network has the nodes of a test, to show their state if it fails.
type network struct {
	mu      sync.Mutex
	edges   []*testEdge
	servers []*Server
}

var networks sync.Map // name of the test -> *network

func networkOf(t *testing.T) *network {
	n, _ := networks.LoadOrStore(t.Name(), new(network))
	return n.(*network)
}

func (n *network) log(t *testing.T) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range n.servers {
		s.mu.Lock()
		res, alive := s.result, s.alive
		s.mu.Unlock()
		var st State
		res.fill(&st)
		t.Logf("supernode on port %d: %d edges, latency %v, routes %v", s.config.ListenPort, alive, st.Edges, st.NhTable)
	}
	for _, e := range n.edges {
		links := make(map[mtypes.Vertex]map[conn.UplinkID][]netip.AddrPort)
		for _, other := range n.edges {
			pk, _ := device.Str2PubKey(other.pub)
			if peer := e.LookupPeer(pk); peer != nil {
				links[other.id] = peer.LiveEndpoints()
			}
		}
		t.Logf("edge %v: links %v, routes %v", e.id, links, e.graph.GetNHTable())
	}
}

func newTestServer(t *testing.T, change func(*mtypes.SuperConfig), edges ...*testEdge) *Server {
	t.Helper()
	key, _ := device.RandomKeyPair()
	config := &mtypes.SuperConfig{PrivKey: key.ToString(), ListenPort: freePort(t), PeerAliveTimeout: 3, SendPingInterval: 1, API_Prefix: "api"}
	config.DisableAf.IPv6 = true
	config.Passwords = mtypes.Passwords{ShowState: "a", AddPeer: "b", DelPeer: "c", UpdatePeer: "d", UpdateSuper: "e"}
	for _, e := range edges {
		config.Peers = append(config.Peers, e.info())
	}
	if change != nil {
		change(config)
	}
	return startServer(t, config)
}

func startServer(t *testing.T, config *mtypes.SuperConfig) *Server {
	t.Helper()
	s, err := New(config, filepath.Join(t.TempDir(), "super.yaml"), mtypes.EdgeConfig{}, device.NewLogger(device.LogLevelSilent, ""), "v0.4.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	s.Start()
	n := networkOf(t)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.servers = append(n.servers, s)
	return s
}

// info has a high cost, so that direct routes are the best ones even if a slow computer causes jitter.
func (e *testEdge) info() mtypes.SuperPeerInfo {
	return mtypes.SuperPeerInfo{NodeID: e.id, Name: fmt.Sprintf("Node%d", e.id), PubKey: e.pub, AdditionalCost: 1000}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			networkOf(t).log(t)
			t.Fatalf("timeout: %v", what)
		}
	}
}

// direct reports whether all these edges have a direct route to each other.
func direct(edges ...*testEdge) bool {
	for _, a := range edges {
		for _, b := range edges {
			if a != b && a.graph.Next(a.id, b.id) != b.id {
				return false
			}
		}
	}
	return true
}

// linked reports whether all these edges have a connection with each other.
func linked(edges ...*testEdge) bool {
	for _, a := range edges {
		for _, b := range edges {
			pk, _ := device.Str2PubKey(b.pub)
			if peer := a.LookupPeer(pk); a != b && (peer == nil || len(peer.LiveEndpoints()) == 0) {
				return false
			}
		}
	}
	return true
}

// broadcast sends a frame, which each of the others has to receive once.
func broadcast(t *testing.T, from *testEdge, to ...*testEdge) {
	t.Helper()
	sendFrame(t, from, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, to...)
}

// unicast sends a frame to a node which has sent one before.
func unicast(t *testing.T, from, to *testEdge) {
	t.Helper()
	sendFrame(t, from, []byte{2, 0, 0, 0, 0, byte(to.id)}, to)
}

func sendFrame(t *testing.T, from *testEdge, mac []byte, to ...*testEdge) {
	t.Helper()
	f := make([]byte, 60)
	copy(f, mac)
	copy(f[6:], []byte{2, 0, 0, 0, 0, byte(from.id), 0x88, 0xb5})
	binary.BigEndian.PutUint64(f[14:], uint64(time.Now().UnixNano()))
	from.tap.in <- f
	for _, e := range to {
		count := 0
		for timeout := time.After(300 * time.Millisecond); ; {
			select {
			case got := <-e.tap.out:
				if string(got[14:22]) == string(f[14:22]) {
					count++
				}
				continue
			case <-timeout:
			}
			break
		}
		if count != 1 {
			t.Errorf("node %v received %d frames of node %v", e.id, count, from.id)
		}
	}
}

func request(t *testing.T, s *Server, method, path string, form url.Values, code int) string {
	t.Helper()
	r := httptest.NewRequest(method, "/api/manage/"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.ManageHandler().ServeHTTP(w, r)
	if w.Code != code {
		t.Fatalf("%v: %d %s", path, w.Code, w.Body)
	}
	return w.Body.String()
}

func exitCode(t *testing.T, what string, e *testEdge, want int) {
	t.Helper()
	select {
	case code := <-e.Wait():
		if code != want {
			t.Errorf("%v: exit code %d instead of %d", what, code, want)
		}
	case <-time.After(10 * time.Second):
		t.Errorf("%v: the edge is still running", what)
	}
}

func TestSuperMode(t *testing.T) {
	t.Parallel()
	e1, e2, e3 := newTestEdge(1, 1), newTestEdge(2, 1, 5), newTestEdge(300, 1)
	s := newTestServer(t, func(c *mtypes.SuperConfig) { c.UsePSKForInterEdge = true }, e1, e2)
	e1.start(t, "v0.4.0", s)
	e2.start(t, "v0.4.9", s)
	waitFor(t, "routes", func() bool { return direct(e1, e2) })
	broadcast(t, e1, e2)
	broadcast(t, e2, e1)

	// The supernode has told node 1 about both uplinks of node 2.
	pk, _ := device.Str2PubKey(e2.pub)
	waitFor(t, "links to all uplinks", func() bool { return len(e1.LookupPeer(pk).LiveEndpoints()) == 2 })

	form := url.Values{"NodeID": {"300"}, "Name": {"Node300"}, "PubKey": {e3.pub}, "AdditionalCost": {"1000"}, "SkipLocalIP": {"false"}}
	request(t, s, "POST", "peer/add?Password=wrong", form, 401)
	var template mtypes.EdgeConfig
	if err := yaml.Unmarshal([]byte(request(t, s, "POST", "peer/add?Password=b", form, 200)), &template); err != nil || template.NodeID != 300 || template.DynamicRoute.SuperNode.Supernodes[0].PubKey != s.publicKey.ToString() {
		t.Errorf("template: %v %+v", err, template)
	}
	request(t, s, "POST", "peer/add?Password=b", form, 409)
	e3.start(t, "v0.4.0", s)
	waitFor(t, "routes with node 300", func() bool { return direct(e1, e2, e3) })
	broadcast(t, e3, e1, e2)
	broadcast(t, e1, e2, e3)

	var st State
	if err := json.Unmarshal([]byte(request(t, s, "GET", "super/state?Password=a", nil, 200)), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.PeerInfo) != 3 || st.NhTable[1][300] != 300 || st.Edges_Nh[1][2]-st.Edges[1][2] < 0.999 || st.Dist[2][300] != st.Edges_Nh[2][300] || st.Dist[2][2] != 0 {
		t.Errorf("state: %+v", st)
	}

	request(t, s, "POST", "peer/update?Password=d&NodeID=2", url.Values{"AdditionalCost": {"1500"}}, 200)
	waitFor(t, "new cost", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.result.reports[2].Cost == 1500000
	})
	request(t, s, "POST", "super/update?Password=e", url.Values{"SendPingInterval": {"5"}}, 400)
	request(t, s, "POST", "super/update?Password=e", url.Values{"SendPingInterval": {"0.5"}}, 200)
	var saved mtypes.SuperConfig
	if err := mtypes.ReadYaml(s.configPath, &saved); err != nil || len(saved.Peers) != 3 || saved.SendPingInterval != 0.5 || saved.Peers[1].AdditionalCost != 1500 {
		t.Errorf("saved config: %v %+v", err, saved)
	}

	request(t, s, "GET", "peer/del?Password=c&NodeID=2", nil, 200)
	exitCode(t, "removed edge", e2, 0)
	pk3, _ := device.Str2PubKey(e3.pub)
	waitFor(t, "removal at the other edges", func() bool { return e1.LookupPeer(pk) == nil && e3.LookupPeer(pk) == nil })
	if e1.LookupPeer(pk3) == nil {
		t.Error("removed the wrong peer")
	}
	request(t, s, "GET", "peer/del?PrivKey="+url.QueryEscape(e3.priv), nil, 200)
	exitCode(t, "edge which leaves", e3, 0)
}

// Without a restart of the edges, their routes and connections have to survive a restart of the supernode.
func TestSupernodeRestart(t *testing.T) {
	t.Parallel()
	e1, e2, e3 := newTestEdge(1, 1), newTestEdge(2, 1), newTestEdge(3, 1)
	s := newTestServer(t, func(c *mtypes.SuperConfig) { c.UsePSKForInterEdge = true }, e1, e2, e3)
	for _, e := range []*testEdge{e1, e2, e3} {
		e.start(t, "v0.4.0", s)
	}
	waitFor(t, "routes", func() bool { return direct(e1, e2, e3) })
	config := *s.config
	s.Close()
	broadcast(t, e1, e2, e3)
	s = startServer(t, &config)
	back := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.alive == 3 && s.complete
	}
	for deadline := time.Now().Add(40 * time.Second); !back(); time.Sleep(20 * time.Millisecond) {
		if !direct(e1, e2, e3) {
			t.Fatal("lost the routes")
		}
		if time.Now().After(deadline) {
			t.Fatal("the edges didn't come back")
		}
	}
	broadcast(t, e2, e1, e3)
}

// While no supernode is available, the edges use the routes of P2P mode.
func TestP2PTakeover(t *testing.T) {
	t.Parallel()
	// Until all of them have changed, frames may get lost or arrive twice.
	agree := func(edges ...*testEdge) bool {
		for _, e := range edges[1:] {
			if !reflect.DeepEqual(e.graph.GetNHTable(), edges[0].graph.GetNHTable()) {
				return false
			}
		}
		return true
	}
	e1, e2, e3 := newTestEdge(1, 1), newTestEdge(2, 1), newTestEdge(3, 1)
	s := newTestServer(t, func(c *mtypes.SuperConfig) {
		c.GraphRecalculateSetting.StaticMode = true
		c.NextHopTable = mtypes.NextHopTable{1: {2: 3, 3: 3}, 2: {1: 3, 3: 3}, 3: {1: 1, 2: 2}}
	}, e1, e2, e3)
	for _, e := range []*testEdge{e1, e2, e3} {
		e.p2p = true
		e.start(t, "v0.4.0", s)
	}
	static := func() bool {
		return agree(e1, e2, e3) && e1.graph.Next(1, 2) == 3 && e2.graph.Next(2, 1) == 3 && e3.graph.Next(3, 1) == 1
	}
	waitFor(t, "routes of the supernode", static)
	waitFor(t, "links", func() bool { return linked(e1, e2, e3) }) // a static table doesn't wait for them
	broadcast(t, e1, e2, e3)
	config := *s.config
	s.Close()
	waitFor(t, "routes of P2P mode", func() bool { return agree(e1, e2, e3) && direct(e1, e2, e3) })
	broadcast(t, e1, e2, e3)
	startServer(t, &config)
	waitFor(t, "return of the supernode", static)
	broadcast(t, e2, e1, e3)
}

func TestSeveralSupernodes(t *testing.T) {
	t.Parallel()
	e1, e2, e3, e4 := newTestEdge(1, 1), newTestEdge(2, 1), newTestEdge(3, 1), newTestEdge(4, 1)
	all := []*testEdge{e1, e2, e3, e4}
	same := func(c *mtypes.SuperConfig) { c.UsePSKForInterEdge, c.PSKSecret = true, "the same" }
	a, b := newTestServer(t, same, all...), newTestServer(t, same, all...)
	e1.start(t, "v0.4.0", a, b)
	e2.start(t, "v0.4.0", b, a)
	e3.start(t, "v0.4.0", a) // no connection with b
	e4.start(t, "v0.4.0", b)
	waitFor(t, "routes", func() bool { return direct(e1, e2, e3) && direct(e1, e2, e4) && direct(e3, e4) == direct(e4, e3) })
	// 3 and 4 have no common supernode, so nobody tells them the address of each other.
	if e3.graph.Next(3, 4) == mtypes.NodeID_Invalid || e4.graph.Next(4, 3) == mtypes.NodeID_Invalid {
		t.Error("no routes between 3 and 4")
	}
	// Broadcasts need the same routes on all nodes. That's not guaranteed for those from 3 and 4,
	// because each of them reports to another supernode.
	check := func() {
		t.Helper()
		broadcast(t, e1, e2, e3, e4)
		broadcast(t, e2, e1, e3, e4)
		for _, e := range []*testEdge{e1, e2} {
			unicast(t, e3, e)
			unicast(t, e4, e)
			unicast(t, e, e3)
			unicast(t, e, e4)
		}
	}
	check()
	a.Close()
	time.Sleep(4 * time.Second) // more than SuperNodeInfoTimeout
	check()                     // 3 has no supernode any more
}

// A node may be in the list of a single supernode. It has to come back together with this supernode.
func TestDifferentLists(t *testing.T) {
	t.Parallel()
	e1, e2, e3, e4 := newTestEdge(1, 1), newTestEdge(2, 1), newTestEdge(3, 1), newTestEdge(4, 1)
	a := newTestServer(t, nil, e1, e2, e4)                                                     // always used, because it has the most edges
	b := newTestServer(t, func(c *mtypes.SuperConfig) { c.PeerAliveTimeout = 60 }, e1, e2, e3) // doesn't notice the interruption
	e1.start(t, "v0.4.0", a, b)
	e2.start(t, "v0.4.0", a, b)
	pk, _ := device.Str2PubKey(e3.pub)
	e4.start(t, "v0.4.0", a)
	known := func() bool { return e1.LookupPeer(pk) != nil && e2.LookupPeer(pk) != nil }
	waitFor(t, "node 3 from b", known)
	waitFor(t, "routes of b", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.result.table[1][2] == 2 && b.result.table[2][1] == 1
	})
	time.Sleep(500 * time.Millisecond) // until the edges have them, so that b has nothing new later

	// b is silent for a while
	b.mu.Lock()
	for _, e := range b.edges {
		b.byPeer.Delete(e.peer)
	}
	time.Sleep(4 * time.Second) // more than SuperNodeInfoTimeout
	request(t, a, "POST", "super/update?Password=e", url.Values{"SendPingInterval": {"0.9"}}, 200)
	waitFor(t, "a decides alone", func() bool { return e1.LookupPeer(pk) == nil && e2.LookupPeer(pk) == nil })
	for _, e := range b.edges {
		b.byPeer.Store(e.peer, e)
	}
	b.mu.Unlock()
	waitFor(t, "node 3 from b again", known)
}

func TestRejectedEdges(t *testing.T) {
	t.Parallel()
	e1, e2 := newTestEdge(1, 1), newTestEdge(2, 1)
	s := newTestServer(t, nil, e1, e2)
	e1.start(t, "v0.5.0", s)
	exitCode(t, "wrong version", e1, int(syscall.ENOSYS))
	e2.id = 7
	e2.start(t, "v0.4.0", s)
	exitCode(t, "wrong NodeID", e2, int(syscall.EPERM))

	// It works with the right one, and it is enough if one of the supernodes accepts the edge.
	other := newTestServer(t, func(c *mtypes.SuperConfig) { c.Peers[0].NodeID = 8 }, e2)
	e2.Close()
	e2.id = 2
	e2.start(t, "v0.4.0", s, other)
	select {
	case code := <-e2.Wait():
		t.Errorf("exit code %d", code)
	case <-time.After(2 * time.Second):
	}
}

// Edges have to measure each other soon after they are connected, not after the first interval.
func TestLongInterval(t *testing.T) {
	t.Parallel()
	var edges []*testEdge
	for id := mtypes.Vertex(1); id <= 5; id++ {
		edges = append(edges, newTestEdge(id, 1))
	}
	s := newTestServer(t, func(c *mtypes.SuperConfig) { c.SendPingInterval, c.PeerAliveTimeout = 60, 200 }, edges...)
	begin := time.Now()
	for _, e := range edges {
		e.start(t, "v0.4.0", s)
	}
	waitFor(t, "routes", func() bool { return direct(edges...) })
	if d := time.Since(begin); d > 10*time.Second {
		t.Errorf("direct routes took %v", d)
	}
}

func TestOldConfig(t *testing.T) {
	t.Parallel()
	_, err := New(&mtypes.SuperConfig{PrivKeyV4: "x"}, "", mtypes.EdgeConfig{}, nil, "v0.4.0")
	if err == nil || !strings.Contains(err.Error(), "PrivKeyV4") {
		t.Errorf("got %v", err)
	}
	info := mtypes.SuperInfo{UseSuperNode: true, PubKeyV4: "x"}
	if info.Check() == nil {
		t.Error("accepted an old edge config")
	}
}
