/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"bytes"
	"slices"
	"sort"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// Why unsynchronized clocks are good enough: if the clock of node i is off by o(i), a measured
// one-way latency is latency(i,j) + o(j) - o(i). In the sum along a path, all offsets cancel except
// for those of the first and the last node, which are the same for every path between them. So the
// shortest path is right, although single values may be far off or negative.
//
// This needs one value of o(i) for all measurements. Clocks drift, but a node publishes its links
// again when they change by more than a tolerance, which limits the error. A clock that starts again
// has a new number, and measurements with the old one are not used.

const (
	// maxLatency allows for a clock that starts in 1970. The sum over 1000 nodes doesn't overflow.
	maxLatency  = int64(1) << 51 // µs
	unreachable = int64(1) << 62
)

// Report contains the links of a node.
type Report struct {
	Clock uint32 // changes when the clock of the node starts again
	Cost  int64  // µs, for passing through or arriving at the node
	Links []Link
}

// Link is a measurement of a node, all in µs.
type Link struct {
	To    mtypes.Vertex
	Clock uint32 // of the other node
	// Latency is the receive time at the clock of the other node - the send time at the own clock.
	Latency int64
	RTT     int64
}

const maxCost = int64(1) << 31

// Equal reports whether both contain the same.
func (r *Report) Equal(o *Report) bool {
	return r.Clock == o.Clock && r.Cost == o.Cost && slices.Equal(r.Links, o.Links)
}

// override replaces the latency. The difference of the clocks remains. Without better knowledge,
// both directions are equal.
func (k Link) override(d time.Duration) Link {
	k.Latency += d.Microseconds() - k.RTT/2
	return k
}

// Valid checks a report of another node.
func (r *Report) Valid() bool {
	for _, k := range r.Links {
		if k.Latency > maxLatency || k.Latency < -maxLatency || k.RTT < 0 || k.RTT > maxLatency {
			return false
		}
	}
	return r.Cost >= 0 && r.Cost <= maxCost
}

// Override replaces the latency to all nodes for which manual returns a value.
func (r *Report) Override(manual func(to mtypes.Vertex) (time.Duration, bool)) *Report {
	ret := *r
	ret.Links = slices.Clone(r.Links)
	for i, k := range ret.Links {
		if d, ok := manual(k.To); ok {
			ret.Links[i] = k.override(d)
		}
	}
	return &ret
}

// AddMissing adds a report for each of these nodes which has none. It contains what the others know:
// the time for the way back is what remains of the round-trip time.
func AddMissing(reports map[mtypes.Vertex]*Report, costs map[mtypes.Vertex]int64) {
	missing := make(map[mtypes.Vertex]*Report)
	for id, cost := range costs {
		if reports[id] != nil {
			continue
		}
		clocks := make(map[uint32]int)
		var links []Link // with the ID of the other node in To, and the clock of the missing one
		for from, r := range reports {
			for _, k := range r.Links {
				if k.To == id {
					clocks[k.Clock]++
					links = append(links, Link{from, k.Clock, k.RTT - k.Latency, k.RTT})
				}
			}
		}
		if len(links) == 0 {
			continue
		}
		r := &Report{Cost: cost}
		most := 0
		for clock, n := range clocks {
			if n > most || (n == most && clock < r.Clock) {
				r.Clock, most = clock, n
			}
		}
		for _, k := range links {
			if k.Clock == r.Clock {
				k.Clock = reports[k.To].Clock
				r.Links = append(r.Links, k)
			}
		}
		missing[id] = r
	}
	for id, r := range missing {
		reports[id] = r
	}
}

type edge struct {
	to      int
	latency int64
	cost    int64 // for passing through or arriving at the other node
}

// graph is a list of edges for each node. Nodes are sorted by ID.
type graph [][]edge

// distances returns the length of the shortest path between all nodes.
func (g graph) distances() (dist [][]int64, weights [][]int64) {
	n := len(g)
	// The errors that remain can give a cycle a negative length. In this case, lengthen all edges
	// equally until there is none. Every node gets the same result, because all use the same data.
	extra := int64(1) // also prevents cycles of length 0
	for ; g.hasNegativeCycle(extra); extra *= 2 {
		extra = max(extra, 64)
	}
	matrix := func() [][]int64 {
		m := make([][]int64, n)
		for i := range m {
			m[i] = make([]int64, n)
			for j := range m[i] {
				m[i][j] = unreachable
			}
		}
		return m
	}
	dist, weights = matrix(), matrix()
	for i, edges := range g {
		for _, e := range edges {
			w := e.latency + e.cost + extra
			weights[i][e.to] = w
			dist[i][e.to] = w
		}
		dist[i][i] = 0
	}
	for k := 0; k < n; k++ {
		for i := 0; i < n; i++ {
			ik := dist[i][k]
			if ik == unreachable {
				continue
			}
			for j, kj := range dist[k] {
				if kj != unreachable && ik+kj < dist[i][j] {
					dist[i][j] = ik + kj
				}
			}
		}
	}
	return
}

func (g graph) hasNegativeCycle(extra int64) bool {
	limit := -int64(len(g)) * maxLatency
	dist := make([]int64, len(g)) // Bellman-Ford from a virtual node with an edge of length 0 to all others
	for range g {
		changed := false
		for i, edges := range g {
			for _, e := range edges {
				if d := dist[i] + e.latency + e.cost + extra; d < dist[e.to] {
					if d < limit {
						return true
					}
					dist[e.to] = d
					changed = true
				}
			}
		}
		if !changed {
			return false
		}
	}
	return len(g) > 0
}

// nextHops returns the first node on the shortest path from every node to every other. If there are
// several, it is the one with the lowest ID. So all nodes agree, and the paths from a node form a tree.
func (g graph) nextHops(ids []mtypes.Vertex) mtypes.NextHopTable {
	dist, weights := g.distances()
	table := make(mtypes.NextHopTable, len(g))
	for i, edges := range g {
		row := make(map[mtypes.Vertex]mtypes.Vertex, len(g))
		sort.Slice(edges, func(a, b int) bool { return edges[a].to < edges[b].to })
		for d := range g {
			if d == i || dist[i][d] == unreachable {
				continue
			}
			for _, e := range edges {
				if dist[e.to][d] != unreachable && weights[i][e.to]+dist[e.to][d] == dist[i][d] {
					row[ids[d]] = ids[e.to]
					break
				}
			}
		}
		table[ids[i]] = row
	}
	return table
}

// member is a node which belongs to the network: this node, its peers, and whoever they have a connection with.
type member struct {
	Peer
	local     []Endpoint // announced by itself
	announced bool       // by another node
	hasLinks  bool
	links     linksBody // all parts
}

// members returns the nodes that belong to the network. known are this node and its peers.
func members(known []Peer, db map[lsaID]*entry) map[mtypes.Vertex]*member {
	type origin struct {
		node  mtypes.Vertex
		links []*lsa
		peers []Peer
	}
	origins := make(map[Key]*origin)
	for _, id := range sortedIDs(db) {
		l := db[id].lsa
		o := origins[l.origin]
		if o == nil {
			o = &origin{node: l.node}
			origins[l.origin] = o
		}
		if id.kind() == kindPeers {
			o.peers = append(o.peers, l.peers...)
		} else {
			o.links = append(o.links, l)
		}
	}

	found := make(map[Key]*member)
	var queue []Key
	add := func(p Peer, announced bool) {
		m := found[p.Key]
		if m == nil {
			m = &member{Peer: Peer{ID: p.ID, Key: p.Key}}
			found[p.Key] = m
			queue = append(queue, p.Key)
		}
		m.announced = m.announced || announced
		if announced {
			m.Endpoints = append(m.Endpoints, p.Endpoints...)
		}
	}
	local := make(map[mtypes.Vertex]Key)
	for _, p := range known {
		local[p.ID] = p.Key
		add(p, false)
	}
	for ; len(queue) > 0; queue = queue[1:] {
		o := origins[queue[0]]
		if o == nil {
			continue
		}
		for _, p := range o.peers {
			if p.Key == queue[0] {
				m := found[p.Key]
				m.local = append(m.local, p.Endpoints...)
				continue
			}
			add(p, queue[0] != known[0].Key)
		}
		if len(o.links) > 0 {
			m := found[queue[0]]
			m.hasLinks, m.links = true, joinParts(o.links)
		}
	}

	ret := make(map[mtypes.Vertex]*member)
	for key, m := range found {
		if o := origins[key]; o != nil && o.node != m.ID {
			if _, isLocal := local[m.ID]; isLocal && local[m.ID] == key {
				m.hasLinks = false // it uses another ID than we know
			} else {
				m.ID = o.node // it knows best
			}
		}
		if owner, ok := local[m.ID]; ok && owner != key {
			continue
		}
		// Two nodes with the same ID: all have to choose the same.
		if other := ret[m.ID]; other == nil || bytes.Compare(key[:], other.Key[:]) < 0 {
			ret[m.ID] = m
		}
	}
	return ret
}

// joinParts ignores parts which are from before the last start.
func joinParts(parts []*lsa) (all linksBody) {
	newest := parts[0]
	for _, p := range parts {
		if p.seq > newest.seq {
			newest = p
		}
	}
	all.clock, all.cost = newest.links.clock, newest.links.cost
	for _, p := range parts {
		if p.links.clock == all.clock {
			all.links = append(all.links, p.links.links...)
		}
	}
	return
}

func sortedIDs(db map[lsaID]*entry) []lsaID {
	ids := make([]lsaID, 0, len(db))
	for id := range db {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare(ids[i][:], ids[j][:]) < 0 })
	return ids
}

// routes returns the next hop table for all members.
func routes(nodes map[mtypes.Vertex]*member) mtypes.NextHopTable {
	reports := make(map[mtypes.Vertex]*Report, len(nodes))
	for id, m := range nodes {
		if m.hasLinks {
			r := &Report{Clock: m.links.clock, Cost: int64(m.links.cost)}
			for _, k := range m.links.links {
				r.Links = append(r.Links, Link{To: k.to, Clock: k.clock, Latency: k.latency})
			}
			reports[id] = r
		}
	}
	table, _ := Routes(reports)
	return table
}

// Routes calculates the shortest paths between all nodes that sent a report. It also returns the
// links which can be used: they work in both directions, and both nodes know the current clock of
// each other.
func Routes(reports map[mtypes.Vertex]*Report) (mtypes.NextHopTable, map[mtypes.Vertex]map[mtypes.Vertex]Link) {
	ids := make([]mtypes.Vertex, 0, len(reports))
	for id := range reports {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	index := make(map[mtypes.Vertex]int, len(ids))
	reported := make(map[mtypes.Vertex]map[mtypes.Vertex]Link, len(ids))
	for i, id := range ids {
		index[id] = i
		reported[id] = make(map[mtypes.Vertex]Link, len(reports[id].Links))
		for _, k := range reports[id].Links {
			if other := reports[k.To]; other != nil && k.To != id && k.Clock == other.Clock {
				reported[id][k.To] = k
			}
		}
	}
	g := make(graph, len(ids))
	used := make(map[mtypes.Vertex]map[mtypes.Vertex]Link, len(ids))
	for i, id := range ids {
		used[id] = make(map[mtypes.Vertex]Link, len(reported[id]))
		for to, k := range reported[id] {
			if _, ok := reported[to][id]; ok {
				used[id][to] = k
				g[i] = append(g[i], edge{index[to], k.Latency, reports[to].Cost})
			}
		}
	}
	return g.nextHops(ids), used
}
