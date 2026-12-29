/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func reports(w *network, ids ...mtypes.Vertex) map[mtypes.Vertex]*Report {
	ret := make(map[mtypes.Vertex]*Report)
	for _, id := range ids {
		r := w.nodes[id].Report()
		ret[id] = &r
	}
	return ret
}

// TestMeasureOnly has clocks which are far off. The routes a supernode calculates have to be right anyway.
func TestMeasureOnly(t *testing.T) {
	w := newNetwork(t, 1)
	w.config = func(c *Config) { c.MeasureOnly = true }
	w.jitter = 200 * time.Microsecond
	for i := mtypes.Vertex(1); i <= 4; i++ {
		w.add(i, time.Duration(i)*777*time.Second, float64(i)*5)
	}
	w.link(1, 2, 10*time.Millisecond, 30*time.Millisecond)
	w.link(2, 3, 10*time.Millisecond, 10*time.Millisecond)
	w.link(1, 3, 50*time.Millisecond, 15*time.Millisecond)
	w.link(3, 4, 10*time.Millisecond, 10*time.Millisecond)
	w.connect()
	w.run(30 * time.Second)

	check := func(what string, table mtypes.NextHopTable, src, dst, next mtypes.Vertex) {
		t.Helper()
		if got := table[src][dst]; got != next {
			t.Errorf("%v: next hop from %v to %v is %v instead of %v", what, src, dst, got, next)
		}
	}
	all := reports(w, 1, 2, 3, 4)
	table, links := Routes(all)
	check("all reports", table, 1, 3, 2) // 20 ms instead of 50 ms
	check("all reports", table, 3, 1, 1) // 15 ms instead of 40 ms
	check("all reports", table, 1, 4, 2)
	if len(links[3]) != 3 || len(links[4]) != 1 {
		t.Errorf("links: %v", links)
	}
	if len(w.nodes[1].db) != 0 {
		t.Error("an engine that only measures has LSAs")
	}

	partial := reports(w, 1, 2, 4)
	AddMissing(partial, map[mtypes.Vertex]int64{1: 0, 2: 0, 3: 0, 4: 0, 5: 0})
	if partial[5] != nil {
		t.Error("added a node nobody has a connection with")
	}
	table, _ = Routes(partial)
	check("node 3 has no report", table, 1, 3, 2)
	check("node 3 has no report", table, 3, 1, 1)
	check("node 3 has no report", table, 4, 1, 3)

	slow := all[1].Override(func(to mtypes.Vertex) (time.Duration, bool) { return 100 * time.Millisecond, to == 2 })
	all[1] = slow
	table, _ = Routes(all)
	check("ManualLatency", table, 1, 3, 3)

	// All links work again soon after a restart, although hellos are rare.
	for _, n := range w.nodes {
		n.SetParams(Params{HelloInterval: time.Minute, DeadInterval: 5 * time.Minute, FilterRadius: 4})
	}
	w.run(2 * time.Minute)
	w.config = func(c *Config) { c.MeasureOnly, c.HelloInterval, c.DeadInterval = true, time.Minute, 5*time.Minute }
	w.add(3, 9*time.Hour, 0)
	w.connect()
	w.run(5 * time.Second)
	table, _ = Routes(reports(w, 1, 2, 3, 4))
	check("after a restart", table, 1, 4, 2)
	check("after a restart", table, 4, 1, 3)
}

// Hellos may have to wait for a handshake. The time until then isn't latency.
func TestSlowHandshake(t *testing.T) {
	for _, measureOnly := range []bool{false, true} {
		w := newNetwork(t, 1)
		w.config = func(c *Config) { c.MeasureOnly = measureOnly }
		a, b := w.add(1, 0, 0), w.add(2, 0, 0)
		w.link(1, 2, time.Millisecond, time.Millisecond)
		w.ready = w.now.Add(6500 * time.Millisecond)
		a.SetNeighbors([]Peer{{ID: 2, Key: b.Public, Live: true}})
		b.SetNeighbors([]Peer{{ID: 1, Key: a.Public, Live: true}})
		w.run(6 * time.Second)
		for range 100 { // also what is reported at first is important, because changes have to wait for CoolDown
			w.run(100 * time.Millisecond)
			for _, n := range []*simNode{a, b} {
				for _, l := range n.Report().Links {
					if l.Latency != 1000 {
						t.Fatalf("measure only %v: node %v reports %d µs", measureOnly, n.id, l.Latency)
					}
				}
			}
		}
		if len(a.Report().Links) != 1 || len(b.Report().Links) != 1 {
			t.Errorf("measure only %v: not connected", measureOnly)
		}
	}
}

// A node publishes its own addresses, also those that nobody uses.
func TestOwnEndpoints(t *testing.T) {
	w := newNetwork(t, 1)
	for i := mtypes.Vertex(1); i <= 3; i++ {
		w.add(i, 0, 0)
	}
	w.link(1, 2, time.Millisecond, time.Millisecond)
	w.link(2, 3, time.Millisecond, time.Millisecond)
	w.connect()
	endpoint := func(ipv6 bool, addr string) Endpoint {
		return Endpoint{conn.NewUplinkID(ipv6, 1), netip.MustParseAddrPort(addr)}
	}
	seen, local := endpoint(false, "192.0.2.1:3001"), endpoint(true, "[2001:db8::1]:3001")
	w.nodes[2].SetNeighbors([]Peer{{ID: 1, Key: w.nodes[1].Public, Endpoints: []Endpoint{seen}}, {ID: 3, Key: w.nodes[3].Public}})
	external := make(map[mtypes.Vertex][]Endpoint)
	refresh := func() {
		w.run(10 * time.Second)
		for id, n := range w.nodes {
			n.changed = true
			r := n.Result()
			n.routes, n.peers, external[id] = r.Routes, r.Peers, r.External
		}
	}
	run := func() KnownPeer {
		t.Helper()
		refresh()
		for _, p := range w.nodes[3].peers {
			if p.ID == 1 {
				return p
			}
		}
		t.Fatal("3 doesn't know 1")
		return KnownPeer{}
	}

	w.nodes[1].SetEndpoints([]Endpoint{local})
	if p := run(); !p.Announced || !reflect.DeepEqual(p.Endpoints, []Endpoint{seen}) || !reflect.DeepEqual(p.Local, []Endpoint{local}) {
		t.Errorf("3 knows %+v", p)
	}
	if !reflect.DeepEqual(external[1], []Endpoint{seen}) || len(external[2]) != 0 {
		t.Errorf("external addresses: %v", external)
	}
	local = endpoint(true, "[2001:db8::2]:3001")
	w.nodes[1].SetEndpoints([]Endpoint{local})
	if p := run(); !reflect.DeepEqual(p.Local, []Endpoint{local}) {
		t.Errorf("after a change, 3 knows %+v", p)
	}
	w.nodes[1].SetEndpoints(nil)
	if p := run(); len(p.Local) != 0 || len(p.Endpoints) != 1 {
		t.Errorf("3 still knows %+v", p)
	}

	// A node isn't announced only because it says so itself.
	w.nodes[1].SetEndpoints([]Endpoint{local})
	run()
	w.unlink(1, 2)
	w.connect()
	w.run(30 * time.Second)
	w.nodes[2].SetNeighbors([]Peer{{ID: 1, Key: w.nodes[1].Public}, {ID: 3, Key: w.nodes[3].Public}})
	refresh()
	if i := slices.IndexFunc(w.nodes[2].peers, func(p KnownPeer) bool { return p.ID == 1 }); i < 0 {
		t.Error("2 doesn't know its peer 1")
	} else if p := w.nodes[2].peers[i]; p.Announced || !reflect.DeepEqual(p.Local, []Endpoint{local}) {
		t.Errorf("2 knows %+v", p)
	}
}
