/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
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
func (t *testTap) MTU() (int, error)      { return DefaultMTU, nil }
func (t *testTap) Name() (string, error)  { return "test", nil }
func (t *testTap) Events() chan tap.Event { return t.events }
func (t *testTap) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}

type testNode struct {
	*Device
	tap *testTap
	key NoisePrivateKey
	id  mtypes.Vertex
}

func newTestNode(t *testing.T, id mtypes.Vertex, uplinks []conn.Uplink, nh mtypes.NextHopTable) *testNode {
	t.Helper()
	return newConfiguredNode(t, &mtypes.EdgeConfig{NodeID: id, DefaultTTL: 10}, uplinks, nh)
}

func newConfiguredNode(t *testing.T, config *mtypes.EdgeConfig, uplinks []conn.Uplink, nh mtypes.NextHopTable) *testNode {
	t.Helper()
	id := config.NodeID
	config.Interface.MTU = DefaultMTU
	config.DynamicRoute.PeerAliveTimeout = 70
	graph, err := path.NewGraph(3, false, mtypes.GraphRecalculateSetting{}, mtypes.NTPInfo{}, mtypes.LoggerInfo{})
	if err != nil {
		t.Fatal(err)
	}
	graph.SetNHTable(nh)
	n := &testNode{id: id, tap: &testTap{in: make(chan []byte), out: make(chan []byte, 100), events: make(chan tap.Event, 1), closed: make(chan struct{})}}
	n.Device, err = NewDevice(n.tap, id, conn.NewMultiBind(uplinks, 0), NewLogger(LogLevelSilent, ""), graph, false, "", config, nil, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	n.key, _ = RandomKeyPair()
	if err := n.SetPrivateKey(n.key); err != nil {
		t.Fatal(err)
	}
	if err := n.wg.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func loopbackUplinks(isps ...uint8) (uplinks []conn.Uplink) {
	for _, isp := range isps {
		uplinks = append(uplinks, conn.Uplink{ID: conn.NewUplinkID(false, isp), Bind: netip.AddrFrom4([4]byte{127, 0, 0, 1})})
	}
	return
}

// know adds other as a peer of n. Without endpoints n has to wait for other.
func (n *testNode) know(t *testing.T, other *testNode, psk NoisePresharedKey, endpoints bool) *Peer {
	t.Helper()
	peer, err := n.NewPeer(other.publicKey, other.id, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	peer.SetPSK(psk)
	if endpoints {
		urls := make(map[conn.UplinkID]string)
		for _, id := range other.bind.Uplinks() {
			urls[id] = fmt.Sprintf("127.0.0.1:%d", other.bind.UplinkPort(id))
		}
		if err := peer.SetEndpoints(urls, true); err != nil {
			t.Fatal(err)
		}
	}
	return peer
}

func frame(dst, src byte, seq uint32) []byte {
	f := make([]byte, 60)
	copy(f, []byte{2, 0, 0, 0, 0, dst, 2, 0, 0, 0, 0, src, 0x88, 0xb5})
	if dst == 0xff {
		copy(f, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	}
	binary.BigEndian.PutUint32(f[14:], seq)
	return f
}

// exchange sends frames from one node until each of the others received one.
func exchange(t *testing.T, what string, dst byte, from *testNode, to ...*testNode) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for _, n := range to {
		for len(n.tap.out) > 0 {
			<-n.tap.out
		}
		for got := false; !got; {
			from.tap.in <- frame(dst, byte(from.id), 1)
			select {
			case <-n.tap.out:
				got = true
			case <-time.After(20 * time.Millisecond):
				if time.Now().After(deadline) {
					t.Fatalf("%v: node %v received nothing", what, n.id)
				}
			}
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(8 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %v", what)
		}
	}
}

func established(peer *Peer) (n int) {
	for _, link := range peer.getLinks() {
		if link.usable() {
			n++
		}
	}
	return
}

// Only a knows addresses. b has to create the 2*3 links from the handshakes of a.
func TestAllLinksComeUp(t *testing.T) {
	nh := mtypes.NextHopTable{1: {2: 2}, 2: {1: 1}}
	a := newTestNode(t, 1, loopbackUplinks(1, 2), nh)
	b := newTestNode(t, 2, loopbackUplinks(1, 5, 9), nh)
	psk := RandomPSK()
	atB := b.know(t, a, psk, false)
	atA := a.know(t, b, psk, true)
	waitFor(t, "6 links at a", func() bool { return established(atA) == 6 })
	waitFor(t, "6 links at b", func() bool { return established(atB) == 6 })
	exchange(t, "broadcast", 0xff, a, b)
	exchange(t, "answer", 1, b, a)
	exchange(t, "unicast", 2, a, b)

	// wg can read the state, but not change it.
	if out := uapi(t, a, "get=1\n\n"); strings.Count(out, "public_key=") != 6 || !strings.HasSuffix(out, "errno=0\n\n") {
		t.Errorf("get: %q", out)
	}
	if out := uapi(t, a, "set=1\nreplace_peers=true\n\n"); strings.Contains(out, "errno=0") || established(atA) != 6 {
		t.Errorf("set: %q", out)
	}

	a.RemovePeer(b.publicKey)
	if len(atA.getLinks()) != 0 || a.LookupPeer(b.publicKey) != nil {
		t.Error("peer still exists after RemovePeer")
	}
}

func TestWrongPSKIsRejected(t *testing.T) {
	nh := mtypes.NextHopTable{1: {2: 2}, 2: {1: 1}}
	a := newTestNode(t, 1, loopbackUplinks(1), nh)
	b := newTestNode(t, 2, loopbackUplinks(1), nh)
	atB := b.know(t, a, RandomPSK(), false)
	atA := a.know(t, b, RandomPSK(), true)
	a.tap.in <- frame(0xff, 1, 1)
	time.Sleep(300 * time.Millisecond)
	if established(atA)+established(atB) != 0 || len(b.tap.out) != 0 {
		t.Error("a session with different preshared keys")
	}
}

// 1 - 2 - 3: node 2 forwards unicast and broadcast frames.
func TestRelay(t *testing.T) {
	nh := mtypes.NextHopTable{1: {2: 2, 3: 2}, 2: {1: 1, 3: 3}, 3: {1: 2, 2: 2}}
	n1 := newTestNode(t, 1, loopbackUplinks(1), nh)
	n2 := newTestNode(t, 2, loopbackUplinks(1, 2), nh)
	n3 := newTestNode(t, 3, loopbackUplinks(1), nh)
	n1.know(t, n2, NoisePresharedKey{}, true)
	n3.know(t, n2, NoisePresharedKey{}, true)
	n2.know(t, n1, NoisePresharedKey{}, false)
	n2.know(t, n3, NoisePresharedKey{}, false)
	exchange(t, "learn 3", 0xff, n3, n2)
	exchange(t, "broadcast", 0xff, n1, n2, n3)
	exchange(t, "answer", 1, n3, n1)
	exchange(t, "unicast", 3, n1, n3)
}

func TestPickLinkAvoidsFailedISPs(t *testing.T) {
	nh := mtypes.NextHopTable{1: {2: 2}, 2: {1: 1}}
	a := newTestNode(t, 1, loopbackUplinks(1, 2), nh)
	b := newTestNode(t, 2, loopbackUplinks(1, 2), nh)
	b.know(t, a, NoisePresharedKey{}, false)
	peer := a.know(t, b, NoisePresharedKey{}, true)
	waitFor(t, "4 links", func() bool { return established(peer) == 4 })
	first := peer.pickLink()
	first.wg.Stop() // loses the session
	next := peer.pickLink()
	if next.Local == first.Local || next.Remote == first.Remote {
		t.Errorf("changed from %v to %v", first, next)
	}
	if peer.pickLink() != next {
		t.Error("the link is not sticky")
	}
}

func uapi(t *testing.T, n *testNode, request string) string {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go n.IpcHandle(server)
	client.SetDeadline(time.Now().Add(5 * time.Second))
	go client.Write([]byte(request))
	var out []byte
	buf := make([]byte, 4096)
	for !strings.Contains(string(out), "errno=") || !strings.HasSuffix(string(out), "\n\n") {
		k, err := client.Read(buf)
		if err != nil {
			t.Fatalf("%v after %q", err, out)
		}
		out = append(out, buf[:k]...)
	}
	return string(out)
}

func newP2PNode(t *testing.T, id mtypes.Vertex, trust string, isps ...uint8) *testNode {
	t.Helper()
	config := &mtypes.EdgeConfig{NodeID: id, DefaultTTL: 10}
	config.DynamicRoute.SendPingInterval = 1
	config.DynamicRoute.P2P.UseP2P = true
	config.DynamicRoute.P2P.TrustMode = trust
	n := newConfiguredNode(t, config, loopbackUplinks(isps...), nil)
	n.Device.Version = "v0.4.7"
	return n
}

// 2 and 3 only know 1, which has no endpoints. They find each other, on all uplinks.
func TestP2PDiscovery(t *testing.T) {
	n1 := newP2PNode(t, 1, "", 1)
	n2 := newP2PNode(t, 2, mtypes.TrustAnyJoined, 1, 2)
	n3 := newP2PNode(t, 3, "", 1, 4)
	n1.know(t, n2, NoisePresharedKey{}, false)
	n1.know(t, n3, NoisePresharedKey{}, false)
	n2.know(t, n1, NoisePresharedKey{}, true)
	n3.know(t, n1, NoisePresharedKey{}, true)
	for _, n := range []*testNode{n1, n2, n3} {
		n.Chan_Device_Initialized <- struct{}{}
	}
	waitFor(t, "connection between 2 and 3", func() bool {
		peer := n2.LookupPeer(n3.publicKey)
		return peer != nil && established(peer) == 4 && n2.graph.Next(2, 3) == 3
	})
	exchange(t, "broadcast", 0xff, n3, n1, n2)
	exchange(t, "answer", 3, n2, n3)
	n1.Close()
	exchange(t, "without 1", 3, n2, n3)
}

// 3 isn't listed at 2, so they only have a connection through 1.
func TestP2PListedOnly(t *testing.T) {
	n1 := newP2PNode(t, 1, "", 1)
	n2 := newP2PNode(t, 2, mtypes.TrustListedOnly, 1)
	n3 := newP2PNode(t, 3, "", 1)
	n1.know(t, n2, NoisePresharedKey{}, false)
	n1.know(t, n3, NoisePresharedKey{}, false)
	n2.know(t, n1, NoisePresharedKey{}, true)
	n3.know(t, n1, NoisePresharedKey{}, true)
	for _, n := range []*testNode{n1, n2, n3} {
		n.Chan_Device_Initialized <- struct{}{}
	}
	waitFor(t, "routes", func() bool { return n2.graph.Next(2, 3) == 1 && n3.graph.Next(3, 2) == 1 })
	exchange(t, "listed", 0xff, n3, n1)
	time.Sleep(100 * time.Millisecond)
	if len(n2.tap.out) > 0 {
		t.Error("2 delivered a frame of 3")
	}
	if n2.LookupPeer(n3.publicKey) != nil {
		t.Error("2 added 3")
	}
	exchange(t, "from 1", 0xff, n1, n2)
}

func TestCompareVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"v0.4.0", "v0.4.0", true}, {"v0.4.0", "v0.4.12", true}, {"v0.4.1-5-gabcdef0", "v0.4.0", true}, {"v0.4", "0.4.3", true},
		{"v0.4.0", "v0.5.0", false}, {"v0.4.0", "v1.4.0", false}, {"v0.3.5-f6", "v0.4.0", false}, {"dummy", "dummy", true}, {"dummy", "v0.4.0", false}, {"v0.300.0", "v0.44.0", false},
	} {
		if compareVersion(c.a, c.b) != c.same {
			t.Errorf("%v %v", c.a, c.b)
		}
	}
}
