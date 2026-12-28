/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"container/heap"
	"crypto/ecdh"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// network simulates nodes, links and clocks in virtual time.
type network struct {
	t      *testing.T
	rnd    *rand.Rand
	now    time.Time
	events events
	nodes  map[mtypes.Vertex]*simNode
	delay  map[[2]mtypes.Vertex]time.Duration // one way
	jitter time.Duration
	loss   float64
	ready  time.Time // messages sent before wait until then, like those that wait for a handshake
	bytes  int
	config func(*Config)
}

type simNode struct {
	*Engine
	id         mtypes.Vertex
	private    Key
	start      time.Time
	offset     time.Duration
	ppm        float64
	routes     mtypes.NextHopTable
	peers      []KnownPeer
	generation int
}

type event struct {
	at time.Time
	n  int
	do func()
}
type events []event

func (e events) Len() int { return len(e) }
func (e events) Less(i, j int) bool {
	return e[i].at.Before(e[j].at) || (e[i].at.Equal(e[j].at) && e[i].n < e[j].n)
}
func (e events) Swap(i, j int) { e[i], e[j] = e[j], e[i] }
func (e *events) Push(x any)   { *e = append(*e, x.(event)) }
func (e *events) Pop() any {
	old := *e
	x := old[len(old)-1]
	*e = old[:len(old)-1]
	return x
}

var eventCount int

func (w *network) after(d time.Duration, do func()) {
	eventCount++
	heap.Push(&w.events, event{w.now.Add(d), eventCount, do})
}

func (w *network) run(d time.Duration) {
	end := w.now.Add(d)
	for len(w.events) > 0 && !w.events[0].at.After(end) {
		e := heap.Pop(&w.events).(event)
		w.now = e.at
		e.do()
	}
	w.now = end
}

func newNetwork(t *testing.T, seed int64) *network {
	return &network{t: t, rnd: rand.New(rand.NewSource(seed)), now: time.Unix(1.8e9, 0), nodes: make(map[mtypes.Vertex]*simNode), delay: make(map[[2]mtypes.Vertex]time.Duration)}
}

func keyPair(rnd *rand.Rand) (private, public Key) {
	rnd.Read(private[:])
	k, _ := ecdh.X25519().NewPrivateKey(private[:])
	return private, Key(k.PublicKey().Bytes())
}

func (w *network) add(id mtypes.Vertex, offset time.Duration, ppm float64) *simNode {
	n := &simNode{id: id, offset: offset, ppm: ppm}
	if old := w.nodes[id]; old != nil { // restart
		n.private, n.generation = old.private, old.generation+1
	} else {
		n.private, _ = keyPair(w.rnd)
	}
	w.nodes[id] = n
	n.start = w.now
	k, _ := ecdh.X25519().NewPrivateKey(n.private[:])
	config := Config{
		Node: id, Private: n.private, Public: Key(k.PublicKey().Bytes()), Version: [2]uint8{0, 4},
		Params: Params{
			HelloInterval: 5 * time.Second, DeadInterval: 20 * time.Second, FilterRadius: 4,
			Tolerance: 5 * time.Millisecond, ToleranceRTT: 0.1, CoolDown: 5 * time.Second,
		},
		Clock: func() time.Time {
			elapsed := w.now.Sub(n.start)
			return w.now.Add(n.offset + time.Duration(float64(elapsed)*n.ppm/1e6))
		},
		Send: func(to Key, msg []byte) {
			w.bytes += len(msg)
			msg = append(msg, make([]byte, -len(msg)&15)...) // like WireGuard
			for _, d := range w.nodes {
				if d.Public != to {
					continue
				}
				delay, ok := w.delay[[2]mtypes.Vertex{id, d.id}]
				if !ok || w.rnd.Float64() < w.loss {
					return
				}
				if w.jitter > 0 {
					delay += time.Duration(w.rnd.ExpFloat64() * float64(w.jitter))
				}
				w.after(max(w.ready.Sub(w.now), 0)+delay, func() {
					if w.nodes[d.id] == d {
						if err := d.Receive(n.Public, msg, w.now); err != nil {
							w.t.Errorf("%v from %v: %v", d.id, id, err)
						}
					}
				})
			}
		},
	}
	if w.config != nil {
		w.config(&config)
	}
	e, err := New(config)
	if err != nil {
		w.t.Fatal(err)
	}
	n.Engine = e
	var tick func()
	tick = func() {
		if w.nodes[id] == n {
			n.Tick(w.now)
			w.after(200*time.Millisecond, tick)
		}
	}
	w.after(time.Duration(w.rnd.Int63n(int64(time.Second))), tick)
	return n
}

func (w *network) link(a, b mtypes.Vertex, ab, ba time.Duration) {
	w.delay[[2]mtypes.Vertex{a, b}] = ab
	w.delay[[2]mtypes.Vertex{b, a}] = ba
}
func (w *network) unlink(a, b mtypes.Vertex) {
	delete(w.delay, [2]mtypes.Vertex{a, b})
	delete(w.delay, [2]mtypes.Vertex{b, a})
}

// connect tells all nodes who their neighbors are.
func (w *network) connect() {
	for id, n := range w.nodes {
		var peers []Peer
		for pair := range w.delay {
			if o := w.nodes[pair[1]]; pair[0] == id && o != nil {
				peers = append(peers, Peer{ID: o.id, Key: o.Public})
			}
		}
		n.SetNeighbors(peers)
	}
}

func (w *network) update() {
	for _, n := range w.nodes {
		if r := n.Result(); r != nil {
			n.routes, n.peers = r.Routes, r.Peers
		}
	}
}

// shortest returns the real latency of the best path between all nodes.
func (w *network) shortest() map[[2]mtypes.Vertex]time.Duration {
	d := make(map[[2]mtypes.Vertex]time.Duration)
	for k, v := range w.delay {
		if w.nodes[k[0]] != nil && w.nodes[k[1]] != nil {
			d[k] = v
		}
	}
	for k := range w.nodes {
		for i := range w.nodes {
			for j := range w.nodes {
				ik, ok1 := d[[2]mtypes.Vertex{i, k}]
				kj, ok2 := d[[2]mtypes.Vertex{k, j}]
				ij, ok3 := d[[2]mtypes.Vertex{i, j}]
				if i != j && ok1 && ok2 && (!ok3 || ik+kj < ij) {
					d[[2]mtypes.Vertex{i, j}] = ik + kj
				}
			}
		}
	}
	return d
}

// follow sends a packet hop by hop, every node uses its own table.
func (w *network) follow(src, dst mtypes.Vertex) (latency time.Duration, ok, loop bool) {
	seen := make(map[mtypes.Vertex]bool)
	for at := src; at != dst; {
		if seen[at] {
			return 0, false, true
		}
		seen[at] = true
		next, has := w.nodes[at].routes[at][dst]
		d, linked := w.delay[[2]mtypes.Vertex{at, next}]
		if !has || !linked || w.nodes[next] == nil {
			return 0, false, false
		}
		latency += d
		at = next
	}
	return latency, true, false
}

type quality struct {
	pairs, unreachable, loops int
	extra, worst              time.Duration
}

func (w *network) check() (q quality) {
	w.update()
	for pair, best := range w.shortest() {
		q.pairs++
		d, ok, loop := w.follow(pair[0], pair[1])
		if loop {
			q.loops++
		}
		if !ok {
			q.unreachable++
			continue
		}
		q.extra += d - best
		q.worst = max(q.worst, d-best)
	}
	return
}

// random connects n nodes with a tree and more links. The latencies differ by direction.
func (w *network) random(n, more int, offset time.Duration, ppm float64) {
	for i := 1; i <= n; i++ {
		w.add(mtypes.Vertex(i), time.Duration((w.rnd.Float64()*2-1)*float64(offset)), (w.rnd.Float64()*2-1)*ppm)
	}
	ms := func() time.Duration { return time.Duration((1 + w.rnd.Float64()*99) * float64(time.Millisecond)) }
	for i := 2; i <= n; i++ {
		w.link(mtypes.Vertex(i), mtypes.Vertex(1+w.rnd.Intn(i-1)), ms(), ms())
	}
	for ; more > 0; more-- {
		a, b := mtypes.Vertex(1+w.rnd.Intn(n)), mtypes.Vertex(1+w.rnd.Intn(n))
		if a != b {
			w.link(a, b, ms(), ms())
		}
	}
	w.connect()
}

func (w *network) mustBeGood(what string, worst time.Duration) {
	w.t.Helper()
	q := w.check()
	w.t.Logf("%v: %+v", what, q)
	if q.pairs == 0 || q.unreachable > 0 || q.loops > 0 || q.worst > worst {
		w.t.Errorf("%v: bad routes", what)
	}
}

// The clocks are wrong by up to 1000 hours, but the routes have to be right, also in one direction only.
func TestRoutesWithWrongClocks(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		w := newNetwork(t, seed)
		w.random(20, 30, 1000*time.Hour, 0)
		w.run(40 * time.Second)
		w.mustBeGood("constant offsets", 0)
		var first mtypes.NextHopTable
		for _, n := range w.nodes {
			if first == nil {
				first = n.routes
			} else if !reflect.DeepEqual(first, n.routes) {
				t.Error("nodes have different tables")
			}
			if len(n.peers) != 19 {
				t.Errorf("node %v knows %d nodes", n.id, len(n.peers))
			}
		}
		w.checkBroadcast()
	}
}

// checkBroadcast checks the tree that path.IG makes from the table.
func (w *network) checkBroadcast() {
	for src := range w.nodes {
		got := map[mtypes.Vertex]int{}
		var receive func(self, in mtypes.Vertex)
		path := func(self, a, b mtypes.Vertex) (nodes []mtypes.Vertex) {
			for a != b {
				nodes = append(nodes, a)
				a = w.nodes[self].routes[a][b]
			}
			return
		}
		receive = func(self, in mtypes.Vertex) {
			if got[self]++; got[self] > 1 {
				return
			}
			next := map[mtypes.Vertex]bool{}
			for _, n := range w.nodes[self].routes[self] {
				next[n] = true
			}
			for n := range next {
				for _, p := range path(self, src, n) {
					if p == self && n != in {
						receive(n, self)
					}
				}
			}
		}
		receive(src, src)
		for id := range w.nodes {
			if got[id] != 1 {
				w.t.Errorf("node %v received %d copies of a broadcast from %v", id, got[id], src)
			}
		}
	}
}

// Free-running clocks, loss and jitter for an hour.
func TestDriftLossJitter(t *testing.T) {
	w := newNetwork(t, 7)
	w.loss, w.jitter = 0.1, 2*time.Millisecond
	w.random(15, 20, time.Hour, 100)
	w.run(time.Minute)
	w.mustBeGood("start", 30*time.Millisecond)
	w.bytes = 0
	var sum quality
	const checks = 360
	for i := 0; i < checks; i++ {
		w.run(10 * time.Second)
		q := w.check()
		sum.pairs += q.pairs
		sum.loops += q.loops
		sum.unreachable += q.unreachable
		sum.extra += q.extra
		sum.worst = max(sum.worst, q.worst)
	}
	t.Logf("%+v, average extra latency %v, %d byte/s per node", sum, sum.extra/time.Duration(sum.pairs), w.bytes/checks/10/len(w.nodes))
	if sum.loops > 0 || sum.unreachable > 0 || sum.worst > 60*time.Millisecond || sum.extra/time.Duration(sum.pairs) > 3*time.Millisecond {
		t.Error("bad routes")
	}
}

func TestFailures(t *testing.T) {
	w := newNetwork(t, 9)
	w.loss = 0.05
	w.random(12, 25, time.Hour, 50)
	w.run(40 * time.Second)
	w.mustBeGood("start", 25*time.Millisecond)

	for i := 0; i < 8; i++ { // links that aren't necessary
		for pair := range w.delay {
			ab, ba := w.delay[pair], w.delay[[2]mtypes.Vertex{pair[1], pair[0]}]
			w.unlink(pair[0], pair[1])
			if len(w.shortest()) == 12*11 {
				break
			}
			w.link(pair[0], pair[1], ab, ba)
		}
	}
	w.run(30 * time.Second)
	w.mustBeGood("8 links are down", 25*time.Millisecond)

	// Restart with a clock in the past. The sequence numbers would be too low.
	w.add(3, -24*time.Hour, 0)
	w.connect()
	w.run(10 * time.Second)
	w.mustBeGood("node restarted", 25*time.Millisecond)

	id := mtypes.Vertex(0)
	for v := range w.nodes { // remove a node which isn't necessary for the others
		n := w.nodes[v]
		delete(w.nodes, v)
		if len(w.shortest()) == 11*10 {
			id = v
			break
		}
		w.nodes[v] = n
	}
	if id == 0 {
		t.Skip("all nodes are necessary")
	}
	w.run(30 * time.Second)
	w.mustBeGood("node is dead", 25*time.Millisecond)
	for _, n := range w.nodes {
		for _, p := range n.peers {
			if p.ID == id && p.Announced {
				t.Error("the dead node is still announced")
			}
		}
	}
}

func TestPartition(t *testing.T) {
	w := newNetwork(t, 3)
	for i := mtypes.Vertex(1); i <= 6; i++ {
		w.add(i, 0, 0)
	}
	for _, l := range [][2]mtypes.Vertex{{1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 6}} {
		w.link(l[0], l[1], 10*time.Millisecond, 10*time.Millisecond)
	}
	w.connect()
	w.run(20 * time.Second)
	w.mustBeGood("line", 0)
	for _, n := range w.nodes { // 1 knows only 2, but learns of 6
		if len(n.peers) != 5 {
			t.Errorf("%v knows %v", n.id, n.peers)
		}
	}
	w.unlink(3, 4)
	w.run(30 * time.Second)
	w.link(1, 3, 5*time.Millisecond, 5*time.Millisecond) // the other half doesn't hear of this
	w.link(4, 6, 5*time.Millisecond, 5*time.Millisecond)
	w.connect()
	w.run(time.Hour) // everything the other side has said expires
	w.mustBeGood("two halves", 0)
	w.link(3, 4, 10*time.Millisecond, 10*time.Millisecond)
	w.connect()
	w.run(15 * time.Second)
	w.mustBeGood("together again", 0)
}

// The links and keys of the node in the middle need several LSAs.
func TestLargeNode(t *testing.T) {
	w := newNetwork(t, 5)
	w.add(1, 0, 0)
	for i := mtypes.Vertex(2); i <= 90; i++ {
		w.add(i, 0, 0)
		w.link(1, i, time.Millisecond, time.Millisecond)
	}
	w.connect()
	w.run(30 * time.Second)
	w.mustBeGood("star", 0)
}
