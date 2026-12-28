/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"math/rand"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func TestSignature(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ { // half of the keys need the negated scalar
		private, public := keyPair(rnd)
		_, other := keyPair(rnd)
		s, err := newSigner(private)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("message")
		sig := s.sign(msg)
		if !verify(public, msg, sig) {
			t.Fatal("valid signature rejected")
		}
		if verify(other, msg, sig) || verify(public, []byte("massage"), sig) {
			t.Fatal("wrong signature accepted")
		}
		sig[rnd.Intn(len(sig))] ^= 1 << rnd.Intn(8)
		if verify(public, msg, sig) {
			t.Fatal("changed signature accepted")
		}
	}
}

func testLSA(t testing.TB, private, public Key, node mtypes.Vertex, kind uint8, seq uint64, change func(*lsa)) *lsa {
	s, err := newSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	l := &lsa{id: newID(public, kind, 0), origin: public, node: node, seq: seq}
	change(l)
	l.encode(s)
	return l
}

func TestEncoding(t *testing.T) {
	private, public := keyPair(rand.New(rand.NewSource(1)))
	peers := []Peer{{ID: 7, Key: public, Endpoints: []Endpoint{
		{0x01, netip.MustParseAddrPort("192.0.2.1:3001")}, {0x82, netip.MustParseAddrPort("[2001:db8::1]:3002")}}}, {ID: 8, Key: private}}
	links := linksBody{clock: 5, cost: 6, links: []link{{7, 8, -9}, {10, 11, maxLatency}}}
	for _, want := range []*lsa{
		testLSA(t, private, public, 3, kindPeers, 4, func(l *lsa) { l.peers = peers }),
		testLSA(t, private, public, 3, kindLinks, 4, func(l *lsa) { l.links = links }),
	} {
		got, err := parseHeader(want.raw)
		if err == nil {
			err = got.parseBody()
		}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%v\ngot  %+v\nwant %+v", err, got, want)
		}
	}
}

func update(version [2]uint8, lsas ...*lsa) []byte {
	msg := []byte{msgUpdate, version[0], version[1], 0, 0}
	for _, l := range lsas {
		msg = be.AppendUint16(msg, 2000)
		msg = be.AppendUint16(msg, uint16(len(l.raw)))
		msg = append(msg, l.raw...)
	}
	be.PutUint16(msg[3:], uint16(len(msg)))
	return msg
}

// A member can't change what others say, and can't take their ID.
func TestForgery(t *testing.T) {
	w := newNetwork(t, 1)
	for i := mtypes.Vertex(1); i <= 3; i++ {
		w.add(i, 0, 0)
	}
	w.link(1, 2, time.Millisecond, time.Millisecond)
	w.link(2, 3, time.Millisecond, time.Millisecond)
	w.connect()
	w.run(10 * time.Second)
	w.mustBeGood("line", 0)
	n1, n2, n3 := w.nodes[1], w.nodes[2], w.nodes[3]

	changed := testLSA(t, n3.private, n3.Public, 3, kindLinks, 1<<60, func(*lsa) {})
	changed.raw[lsaHeaderLen]++
	if n1.Receive(n2.Public, update(n1.Version, changed), w.now) != errSignature {
		t.Error("changed LSA accepted")
	}
	before := n1.dbHash(w.now)

	// 2 invents a node with the ID of 3 and connects it with itself.
	private, public := keyPair(w.rnd)
	for ; string(public[:]) > string(n3.Public[:]); private, public = keyPair(w.rnd) {
	} // it would win if 3 weren't a peer of anyone
	fake := testLSA(t, private, public, 3, kindLinks, 1, func(l *lsa) { l.links.links = []link{{1, n1.clock, 1}} })
	if err := n1.Receive(n2.Public, update(n1.Version, fake), w.now); err != nil {
		t.Error(err)
	}
	if n1.dbHash(w.now) == before {
		t.Error("valid LSA not stored")
	}
	w.run(5 * time.Second)
	w.mustBeGood("with an unknown node", 0) // nobody announced it

	if err := n1.Receive(n2.Public, []byte{msgHello, 0, 5, 0, 5}, w.now); err == nil {
		t.Error("wrong version accepted")
	}
}

func TestManualLatency(t *testing.T) {
	w := newNetwork(t, 1)
	w.config = func(c *Config) {
		if c.Node == 1 {
			c.ManualLatency = func(to mtypes.Vertex) (time.Duration, bool) { return 50 * time.Millisecond, to == 3 }
		}
	}
	for i := mtypes.Vertex(1); i <= 3; i++ {
		w.add(i, time.Duration(i)*time.Hour, 0)
	}
	for _, l := range [][2]mtypes.Vertex{{1, 2}, {2, 3}, {1, 3}} {
		w.link(l[0], l[1], 10*time.Millisecond, 10*time.Millisecond)
	}
	w.connect()
	w.run(20 * time.Second)
	w.update()
	if r := w.nodes[2].routes; r[1][3] != 2 || r[3][1] != 1 {
		t.Errorf("%v", r)
	}
}

// With wrong data, all nodes still need the same table without loops.
func TestNegativeCycles(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		n := 2 + rnd.Intn(8)
		g := make(graph, n)
		ids := make([]mtypes.Vertex, n)
		for a := range g {
			ids[a] = mtypes.Vertex(a)
			for b := range g {
				if a != b && rnd.Intn(2) == 0 {
					g[a] = append(g[a], edge{b, rnd.Int63n(200) - 100 + int64(rnd.Intn(2))*-maxLatency/2*int64(i%2), 0})
				}
			}
		}
		next := g.nextHops(ids)
		for _, a := range ids {
			for _, b := range ids {
				at := a
				for hops := 0; at != b; hops++ {
					hop, ok := next[at][b]
					if !ok && at == a {
						break
					}
					if !ok || hops > n {
						t.Fatalf("loop or dead end from %v to %v: %v", a, b, next)
					}
					at = hop
				}
			}
		}
	}
}

func FuzzReceive(f *testing.F) {
	private, public := keyPair(rand.New(rand.NewSource(1)))
	_, neighbor := keyPair(rand.New(rand.NewSource(2)))
	for kind := uint8(0); kind < 10; kind++ {
		f.Add(append([]byte{kind, 0, 4, 0, 45}, make([]byte, 40)...))
	}
	f.Add(update([2]uint8{0, 4}, testLSA(f, private, public, 1, kindPeers, 1, func(l *lsa) { l.peers = []Peer{{ID: 2, Key: neighbor}} })))
	now := time.Unix(1.8e9, 0)
	f.Fuzz(func(t *testing.T, msg []byte) {
		e, err := New(Config{Node: 1, Private: private, Public: public, Version: [2]uint8{0, 4}, Clock: func() time.Time { return now }, Send: func(Key, []byte) {}})
		if err != nil {
			t.Fatal(err)
		}
		e.SetNeighbors([]Peer{{ID: 2, Key: neighbor}})
		e.Receive(neighbor, msg, now)
		e.Tick(now)
		e.Result()
		// The body of an LSA is read after its signature was checked, so test it without.
		if len(msg) > headerLen+4 {
			if l, err := parseHeader(msg[headerLen+4:]); err == nil {
				l.parseBody()
			}
		}
	})
}
