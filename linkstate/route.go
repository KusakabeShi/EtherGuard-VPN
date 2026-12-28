/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package linkstate

import (
	"bytes"
	"sort"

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
	announced bool // by another node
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
	ids := make([]mtypes.Vertex, 0, len(nodes))
	for id, m := range nodes {
		if m.hasLinks {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	index := make(map[mtypes.Vertex]int, len(ids))
	reports := make([]map[mtypes.Vertex]link, len(ids))
	for i, id := range ids {
		index[id] = i
		reports[i] = make(map[mtypes.Vertex]link)
		for _, k := range nodes[id].links.links {
			reports[i][k.to] = k
		}
	}
	g := make(graph, len(ids))
	for i, id := range ids {
		for to, k := range reports[i] {
			j, ok := index[to]
			if !ok || j == i || k.clock != nodes[to].links.clock {
				continue
			}
			// The link has to work in both directions.
			if back, ok := reports[j][id]; ok && back.clock == nodes[id].links.clock {
				g[i] = append(g[i], edge{j, k.latency, int64(nodes[to].links.cost)})
			}
		}
	}
	return g.nextHops(ids)
}
