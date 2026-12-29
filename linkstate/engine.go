/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

// Package linkstate measures the links between nodes and finds the best routes. Supernodes use the
// calculation, and edges only the measurement if they have a supernode (Config.MeasureOnly).
// In P2P mode, it is a routing protocol like OSPF:
//
//   - Neighbors measure the latency of the link between them. A link is only used after both sides
//     answered and have the same information about the network.
//   - Every node publishes its links in link-state advertisements (LSAs). They have a sequence number
//     and a signature, and are sent to all nodes. Every neighbor has to acknowledge them.
//   - Neighbors compare a hash of all their LSAs regularly and exchange what is missing.
//   - Every node calculates the shortest paths. As all have the same information, all get the same result.
//
// The package has no timers and no sockets of its own, see Engine.Tick and Config.Send.
package linkstate

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const (
	// An LSA is valid for maxLifetime. Its origin publishes it again after refreshInterval.
	maxLifetime     = 40 * time.Minute
	refreshInterval = 12 * time.Minute
	// Shortly before the end, an LSA isn't given to others any more.
	minLifetime = time.Minute

	minRetransmit = 250 * time.Millisecond
	maxRetransmit = 5 * time.Second
	maxTries      = 20

	minPublishInterval = time.Second
	compareInterval    = 2 * time.Second
	fastHelloInterval  = time.Second
	fastHellos         = 3
	firstHellos        = 5
	requestBatch       = 32
	maxLSAs            = 1 << 14
	clockJump          = 50 * time.Millisecond
)

type Config struct {
	Node    mtypes.Vertex
	Private Key
	Public  Key
	// Version must be the same on all nodes.
	Version [2]uint8
	// MeasureOnly turns off everything except for the measurement of the latency, see Engine.Report.
	MeasureOnly bool
	Params

	// ManualLatency replaces measured values in LSAs. It may be nil.
	ManualLatency func(to mtypes.Vertex) (time.Duration, bool)

	// Clock may be off by any value, but it must not jump.
	Clock func() time.Time
	// Send may lose messages. It is not called while the engine is locked.
	Send func(to Key, msg []byte)
	Logf func(format string, args ...any)
}

// Params can be changed at any time, see Engine.SetParams.
type Params struct {
	HelloInterval time.Duration
	DeadInterval  time.Duration
	Cost          time.Duration // for passing through this node
	FilterRadius  int           // the latency is the median of 2*FilterRadius+1 values

	// A changed latency is published if it differs by more than Tolerance + RTT * ToleranceRTT, at
	// most once in CoolDown.
	Tolerance    time.Duration
	ToleranceRTT float64
	CoolDown     time.Duration
}

type Engine struct {
	Config
	signer *signer
	clock  uint32

	mu         sync.Mutex
	neighbors  map[Key]*neighbor
	db         map[lsaID]*entry
	own        map[lsaID]*ownLSA
	hash       uint64 // of db, if hashValid
	hashValid  bool
	endpoints  []Endpoint // own ones
	changed    bool       // db or neighbors
	published  time.Time
	report     Report
	stored     time.Time // last change of db
	expired    time.Time // last search for expired LSAs
	complained time.Time
	outbox     []message
}

type message struct {
	to  Key
	msg []byte
}

type entry struct {
	*lsa
	expires time.Time
	hash    uint64
}

type ownLSA struct {
	seq       uint64
	published time.Time
	body      []byte // what was published, to find changes
}

// sample is one measurement, in µs
type sample struct{ latency, rtt int64 }

type neighbor struct {
	Peer // with the endpoints that work now

	hellos    map[uint64]hello // without answer
	lastHello time.Time
	attempts  int  // hellos since the neighbor is live
	answered  bool // the last hello
	lastReply time.Time
	up        bool // answers
	synced    bool // has given us its LSAs, so it can be used

	clock   uint32
	samples []sample
	// what the last LSA says
	advertised    sample
	hasAdvertised bool

	pending map[lsaID]*pending // LSAs it has to acknowledge

	// Download of LSAs which it has and we don't.
	pulling   bool
	listing   bool
	after     lsaID
	missing   map[lsaID]uint64
	requested map[lsaID]bool
	tries     int
	nextPull  time.Time
	lastPull  time.Time
}

type hello struct{ mono, clock time.Time }

type pending struct {
	seq   uint64
	tries int
	next  time.Time
}

func New(c Config) (*Engine, error) {
	s, err := newSigner(c.Private)
	if err != nil {
		return nil, err
	}
	e := &Engine{Config: c, signer: s, neighbors: make(map[Key]*neighbor), db: make(map[lsaID]*entry), own: make(map[lsaID]*ownLSA), changed: true}
	var b [4]byte
	rand.Read(b[:])
	e.clock = be.Uint32(b[:])
	if e.Logf == nil {
		e.Logf = func(string, ...any) {}
	}
	e.SetParams(c.Params)
	return e, nil
}

// SetParams replaces the parameters.
func (e *Engine) SetParams(p Params) {
	p.HelloInterval = max(p.HelloInterval, 100*time.Millisecond)
	p.DeadInterval = max(p.DeadInterval, p.HelloInterval*5/2)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Params = p
}

// Report returns the current links of this node.
func (e *Engine) Report() Report {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.report // its slice is never modified
}

// SetNeighbors replaces the list of nodes which this node has a connection with, or wants to have.
func (e *Engine) SetNeighbors(peers []Peer) {
	e.mu.Lock()
	defer e.mu.Unlock()
	keep := make(map[Key]bool, len(peers))
	for _, p := range peers {
		keep[p.Key] = true
		n := e.neighbors[p.Key]
		if n == nil {
			n = &neighbor{hellos: make(map[uint64]hello), pending: make(map[lsaID]*pending)}
			e.neighbors[p.Key] = n
			e.changed = true
		}
		sort.Slice(p.Endpoints, func(i, j int) bool { return p.Endpoints[i].Uplink < p.Endpoints[j].Uplink })
		p.Endpoints = p.Endpoints[:min(len(p.Endpoints), maxPeerEndpoints)]
		if p.Live && !n.Live {
			n.attempts = 0
		}
		n.Peer = p
	}
	for key := range e.neighbors {
		if !keep[key] {
			delete(e.neighbors, key)
			e.changed = true
		}
	}
}

// SetEndpoints sets the addresses of this node which are published in addition to those that its neighbors see.
func (e *Engine) SetEndpoints(list []Endpoint) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.endpoints = list[:min(len(list), maxPeerEndpoints)]
}

// Tick has to be called several times per second.
func (e *Engine) Tick(now time.Time) {
	e.mu.Lock()
	defer e.flush()
	for _, n := range e.neighbors {
		if n.up && now.Sub(n.lastReply) > e.DeadInterval {
			e.down(n)
		}
		interval := e.HelloInterval
		if n.up && (!n.answered || len(n.samples) < fastHellos) {
			interval = min(interval, fastHelloInterval)
		}
		if !n.up && n.Live && n.attempts < firstHellos { // former ones may have been lost without a connection
			interval = min(interval, fastHelloInterval)
		}
		if now.Sub(n.lastHello) >= interval {
			n.attempts++
			e.hello(n, now)
		}
		if n.up {
			e.pull(n, now)
		}
	}
	if now.Sub(e.expired) >= time.Second {
		e.expired = now
		for id, l := range e.db {
			if !now.Before(l.expires) {
				delete(e.db, id)
				e.changed = true
			}
		}
		e.hashValid = false // LSAs near their end don't count
	}
	e.publish(now)
	e.retransmit(now)
}

// flush sends the outbox and unlocks the engine.
func (e *Engine) flush() {
	out := e.outbox
	e.outbox = nil
	e.mu.Unlock()
	for _, m := range out {
		e.Send(m.to, m.msg)
	}
}

func (e *Engine) message(kind uint8) []byte {
	return append(make([]byte, 0, 64), kind, e.Version[0], e.Version[1], 0, 0)
}

func (e *Engine) send(n *neighbor, msg []byte) {
	be.PutUint16(msg[3:], uint16(len(msg)))
	e.outbox = append(e.outbox, message{n.Key, msg})
}

func (e *Engine) down(n *neighbor) {
	e.Logf("Lost connection with node %v", n.ID.ToString())
	n.up, n.synced, n.pulling = false, false, false
	n.samples, n.hasAdvertised = nil, false
	clear(n.pending)
	clear(n.hellos)
}

func (e *Engine) hello(n *neighbor, now time.Time) {
	for nonce, h := range n.hellos {
		if now.Sub(h.mono) > e.DeadInterval {
			delete(n.hellos, nonce)
		}
	}
	var b [8]byte
	rand.Read(b[:])
	n.hellos[be.Uint64(b[:])] = hello{now, e.Clock()}
	n.lastHello = now
	n.answered = false
	msg := append(e.message(msgHello), b[:]...)
	msg = be.AppendUint64(msg, e.dbHash(now))
	e.send(n, be.AppendUint32(msg, e.clock))
}

// Receive processes a message of a neighbor, whose identity must be verified already. now is the
// time of its arrival.
func (e *Engine) Receive(from Key, msg []byte, now time.Time) error {
	clock := e.Clock() // before waiting for the lock
	e.mu.Lock()
	defer e.flush()
	n := e.neighbors[from]
	if n == nil {
		return nil
	}
	if len(msg) < headerLen {
		return errMalformed
	}
	if v := [2]uint8(msg[1:3]); v != e.Version {
		if now.Sub(e.complained) > time.Minute {
			e.complained = now
			return fmt.Errorf("node has version %d.%d, this node has version %d.%d", v[0], v[1], e.Version[0], e.Version[1])
		}
		return nil
	}
	length := int(be.Uint16(msg[3:]))
	if length < headerLen || length > len(msg) || length > MaxMessage {
		return errMalformed
	}
	r := reader{b: msg[headerLen:length]}
	switch msg[0] {
	case msgHello:
		nonce, hash, clockID := r.u64(), r.u64(), r.u32()
		if r.err != nil {
			return r.err
		}
		reply := be.AppendUint64(e.message(msgReply), nonce)
		reply = be.AppendUint32(reply, e.clock)
		reply = be.AppendUint64(reply, uint64(clock.UnixMicro()))
		reply = be.AppendUint64(reply, e.dbHash(now))
		reply = be.AppendUint32(reply, uint32(min(e.Clock().Sub(clock).Microseconds(), 1<<31))) // time since the arrival
		e.send(n, reply)
		restarted := len(n.samples) > 0 && clockID != n.clock
		if (!n.up || restarted) && now.Sub(n.lastHello) >= fastHelloInterval {
			e.hello(n, now)
		}
		e.compare(n, hash, now)
	case msgReply:
		nonce, clockID, received, hash, delay := r.u64(), r.u32(), int64(r.u64()), r.u64(), r.u32()
		if r.err != nil {
			return r.err
		}
		h, ok := n.hellos[nonce]
		if !ok {
			return nil
		}
		delete(n.hellos, nonce)
		rtt := max(now.Sub(h.mono).Microseconds()-int64(delay), 0)
		e.measured(n, clockID, sample{received - h.clock.UnixMicro(), rtt}, now)
		if h.mono.Equal(n.lastHello) {
			n.answered = true
		}
		e.compare(n, hash, now)
	}
	if e.MeasureOnly {
		return nil
	}
	switch msg[0] {
	case msgHello, msgReply:
	case msgUpdate, msgData:
		return e.receiveLSAs(n, &r, msg[0] == msgUpdate, now)
	case msgAck:
		for len(r.b) > 0 {
			id, seq := r.id(), r.u64()
			if p := n.pending[id]; p != nil && p.seq <= seq {
				delete(n.pending, id)
			}
		}
		return r.err
	case msgList:
		after := r.id()
		if r.err != nil {
			return r.err
		}
		e.sendIDs(n, after, now)
	case msgIDs:
		return e.receiveIDs(n, &r, now)
	case msgRequest:
		var ids []lsaID
		for len(r.b) > 0 && len(ids) < requestBatch {
			ids = append(ids, r.id())
		}
		if r.err != nil {
			return r.err
		}
		e.sendLSAs(n, msgData, ids, now)
	default:
		return errMalformed
	}
	return nil
}

func (e *Engine) measured(n *neighbor, clockID uint32, s sample, now time.Time) {
	if s.latency > maxLatency || s.latency < -maxLatency {
		return
	}
	n.lastReply = now
	if !n.up {
		e.Logf("Connected with node %v", n.ID.ToString())
		n.up = true
		e.startPull(n, now)
		// This hello and others may have waited for the handshake, so their time is useless.
		clear(n.hellos)
		e.hello(n, now)
		return
	}
	if len(n.samples) > 0 {
		// Without a jump of a clock, latency and rtt limit how much the difference can change.
		m := n.median()
		d := s.latency - m.latency
		if limit := max(s.rtt, m.rtt) + clockJump.Microseconds(); n.clock != clockID || d > limit || d < -limit {
			n.samples, n.hasAdvertised = nil, false
		}
	}
	n.clock = clockID
	n.samples = append(n.samples, s)
	n.samples = n.samples[max(len(n.samples)-2*e.FilterRadius-1, 0):]
}

func (n *neighbor) median() (m sample) {
	latencies, rtts := make([]int64, len(n.samples)), make([]int64, len(n.samples))
	for i, s := range n.samples {
		latencies[i], rtts[i] = s.latency, s.rtt
	}
	slices.Sort(latencies)
	slices.Sort(rtts)
	return sample{latencies[(len(latencies)-1)/2], rtts[(len(rtts)-1)/2]}
}

func (n *neighbor) timeout(tries int) time.Duration {
	d := minRetransmit
	if len(n.samples) > 0 {
		d = max(d, 2*time.Duration(n.median().rtt)*time.Microsecond)
	}
	return min(d<<min(tries, 5), maxRetransmit)
}

// ---- LSAs of this node

// updateReport updates the links of this node if there is a relevant change. force updates all values.
func (e *Engine) updateReport(force bool, now time.Time) {
	var measured []*neighbor
	for _, n := range e.neighbors {
		if n.up && len(n.samples) > 0 {
			measured = append(measured, n)
		}
	}
	slices.SortFunc(measured, func(a, b *neighbor) int { return cmp.Compare(a.ID, b.ID) })

	r := Report{Clock: e.clock, Cost: min(max(e.Cost.Microseconds(), 0), maxCost)}
	update := force
	values := make([]sample, len(measured))
	for i, n := range measured {
		m := n.median()
		m.latency = min(max(m.latency, -maxLatency), maxLatency)
		values[i] = m
		diff := m.latency - n.advertised.latency
		tolerance := e.Tolerance.Microseconds() + int64(e.ToleranceRTT*float64(m.rtt))
		if !n.hasAdvertised || ((diff > tolerance || diff < -tolerance) && now.Sub(e.published) >= e.CoolDown) {
			update = true
		}
	}
	for i, n := range measured {
		if update { // all at once, so that the clock is the same
			n.advertised, n.hasAdvertised = values[i], true
		}
		r.Links = append(r.Links, Link{n.ID, n.clock, n.advertised.latency, n.advertised.rtt})
	}
	if !r.Equal(&e.report) {
		e.report = r
		e.published = now
	}
}

// publish updates the report and publishes the LSAs of this node which have changed or are too old.
func (e *Engine) publish(now time.Time) {
	if now.Sub(e.published) < minPublishInterval {
		return
	}
	old := e.own[newID(e.Public, kindLinks, 0)]
	e.updateReport(old != nil && now.Sub(old.published) >= refreshInterval, now)
	if e.MeasureOnly {
		return
	}
	wanted := make(map[lsaID]*lsa)
	add := func(kind uint8, part int) *lsa {
		l := &lsa{id: newID(e.Public, kind, uint8(part)), origin: e.Public, node: e.Node}
		l.links.clock, l.links.cost = e.clock, uint32(e.report.Cost)
		wanted[l.id] = l
		return l
	}

	links := add(kindLinks, 0)
	peers := add(kindPeers, 0)
	byID := make(map[mtypes.Vertex]*neighbor, len(e.neighbors))
	for _, n := range e.neighbors {
		byID[n.ID] = n
	}
	size, count := 0, 0
	if len(e.endpoints) > 0 {
		self := Peer{ID: e.Node, Key: e.Public, Endpoints: e.endpoints}
		peers.peers = append(peers.peers, self)
		size = len(appendPeer(nil, self))
	}
	for _, k := range e.report.Links {
		n := byID[k.To]
		if n == nil || !n.synced {
			continue
		}
		if e.ManualLatency != nil {
			if d, ok := e.ManualLatency(k.To); ok {
				k = k.override(d)
			}
		}
		if count > 0 && count%maxLinksPerPart == 0 && count/maxLinksPerPart < 256 {
			links = add(kindLinks, count/maxLinksPerPart)
		}
		count++
		links.links.links = append(links.links.links, link{k.To, k.Clock, k.Latency})

		length := len(appendPeer(nil, n.Peer))
		if size += length; size > maxLSABody && peers.id[9] < 255 {
			peers = add(kindPeers, int(peers.id[9])+1)
			size = length
		}
		peers.peers = append(peers.peers, n.Peer)
	}
	for id := range e.own {
		if wanted[id] == nil { // a part which is no longer necessary
			add(id.kind(), int(id[9]))
		}
	}

	for id, l := range wanted {
		old := e.own[id]
		if old == nil {
			old = &ownLSA{}
			e.own[id] = old
		}
		body := l.body()
		if old.body != nil && bytes.Equal(old.body, body) && now.Sub(old.published) < refreshInterval {
			continue
		}
		// After a restart, the sequence number has to be higher than before.
		old.seq = max(old.seq+1, uint64(max(e.Clock().UnixMicro(), 1)))
		old.body, old.published = body, now
		l.seq = old.seq
		l.encode(e.signer)
		e.published = now
		e.store(l, now.Add(maxLifetime), nil, now)
	}
}

// body returns the content without sequence number and signature.
func (l *lsa) body() []byte {
	var b []byte
	b = be.AppendUint32(b, l.links.clock)
	b = be.AppendUint32(b, l.links.cost)
	for _, k := range l.links.links {
		b = be.AppendUint16(b, uint16(k.to))
		b = be.AppendUint32(b, k.clock)
		b = be.AppendUint64(b, uint64(k.latency))
	}
	for _, p := range l.peers {
		b = appendPeer(b, p)
	}
	return b
}

// ---- flooding

// store adds an LSA to the database and sends it to all neighbors except the one it is from.
func (e *Engine) store(l *lsa, expires time.Time, from *neighbor, now time.Time) {
	var b [18]byte
	copy(b[:], l.id[:])
	be.PutUint64(b[10:], l.seq)
	sum := sha256.Sum256(b[:])
	e.db[l.id] = &entry{l, expires, be.Uint64(sum[:])}
	e.hashValid = false
	e.changed = true
	e.stored = now
	for _, n := range e.neighbors {
		if n.up && n != from {
			n.pending[l.id] = &pending{seq: l.seq, next: now}
		}
	}
}

func (e *Engine) receiveLSAs(n *neighbor, r *reader, ack bool, now time.Time) error {
	var firstErr error
	acks := e.message(msgAck)
	for len(r.b) > 0 {
		lifetime := time.Duration(r.u16()) * time.Second
		raw := r.bytes(int(r.u16()))
		if r.err != nil {
			return r.err
		}
		l, err := parseHeader(append([]byte(nil), raw...))
		if err == nil {
			err = e.receiveLSA(n, l, min(lifetime, maxLifetime), now)
		}
		if err != nil {
			firstErr = cmpErr(firstErr, err)
			continue
		}
		acks = append(acks, l.id[:]...)
		acks = be.AppendUint64(acks, l.seq)
	}
	if ack && len(acks) > headerLen {
		e.send(n, acks)
	}
	e.publish(now)
	e.pull(n, now)
	e.retransmit(now)
	return firstErr
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

func (e *Engine) receiveLSA(n *neighbor, l *lsa, lifetime time.Duration, now time.Time) error {
	old := e.db[l.id]
	if old != nil && old.origin != l.origin {
		return errMalformed
	}
	if p := n.pending[l.id]; p != nil && p.seq <= l.seq {
		delete(n.pending, l.id) // it has this LSA already
	}
	if old != nil && l.seq <= old.seq {
		delete(n.missing, l.id)
		if l.seq < old.seq && n.up && n.pending[l.id] == nil {
			n.pending[l.id] = &pending{seq: old.seq, next: now}
		}
		return nil
	}
	if old == nil && len(e.db) >= maxLSAs {
		return fmt.Errorf("more than %d LSAs", maxLSAs)
	}
	if err := l.parseBody(); err != nil {
		return err
	}
	if n.missing[l.id] <= l.seq {
		delete(n.missing, l.id)
	}
	if l.origin == e.Public {
		// It is from before a restart. Publish a newer one, even if it is empty.
		own := e.own[l.id]
		if own == nil {
			own = &ownLSA{}
			e.own[l.id] = own
		}
		own.seq, own.body = max(own.seq, l.seq), nil
		e.published = time.Time{}
		return nil
	}
	if lifetime < minLifetime {
		return nil
	}
	e.store(l, now.Add(lifetime), n, now)
	return nil
}

func (e *Engine) retransmit(now time.Time) {
	for _, n := range e.neighbors {
		if !n.up {
			continue
		}
		var ids []lsaID
		for id, p := range n.pending {
			if now.Before(p.next) {
				continue
			}
			if p.tries >= maxTries || e.db[id] == nil {
				delete(n.pending, id) // the comparison of the hashes finds it again
				continue
			}
			p.seq = e.db[id].seq
			p.next = now.Add(n.timeout(p.tries))
			p.tries++
			ids = append(ids, id)
		}
		e.sendLSAs(n, msgUpdate, ids, now)
	}
}

func (e *Engine) sendLSAs(n *neighbor, kind uint8, ids []lsaID, now time.Time) {
	msg := e.message(kind)
	for _, id := range ids {
		l := e.db[id]
		if l == nil {
			continue
		}
		if len(msg)+4+len(l.raw) > MaxMessage {
			e.send(n, msg)
			msg = e.message(kind)
		}
		msg = be.AppendUint16(msg, toSeconds(l.expires.Sub(now)))
		msg = be.AppendUint16(msg, uint16(len(l.raw)))
		msg = append(msg, l.raw...)
	}
	if len(msg) > headerLen {
		e.send(n, msg)
	}
}

// ---- comparison of the databases

func (e *Engine) current(l *entry, now time.Time) bool { return l.expires.Sub(now) > minLifetime }

func (e *Engine) dbHash(now time.Time) uint64 {
	if !e.hashValid {
		e.hash = 0
		for _, l := range e.db {
			if e.current(l, now) {
				e.hash ^= l.hash
			}
		}
		e.hashValid = true
	}
	return e.hash
}

func (e *Engine) compare(n *neighbor, hash uint64, now time.Time) {
	if e.MeasureOnly || !n.up || hash == e.dbHash(now) {
		if n.up && !n.synced {
			n.synced, n.pulling = true, false
		}
		return
	}
	if n.synced && (len(n.pending) > 0 || now.Sub(e.stored) < compareInterval) {
		return // an update is on its way
	}
	if !n.pulling && now.Sub(n.lastPull) >= compareInterval {
		e.startPull(n, now)
	}
}

func (e *Engine) startPull(n *neighbor, now time.Time) {
	n.pulling, n.listing = true, true
	n.after = lsaID{}
	n.missing, n.requested = make(map[lsaID]uint64), nil
	n.tries, n.nextPull = 0, now
	e.pull(n, now)
}

// pull sends the next question of the download, or repeats the last one if there was no answer.
func (e *Engine) pull(n *neighbor, now time.Time) {
	if !n.pulling || e.MeasureOnly {
		return
	}
	if !n.listing {
		answered := true
		for id := range n.requested {
			if _, ok := n.missing[id]; ok {
				answered = false
			}
		}
		if answered && n.requested != nil {
			n.requested, n.tries, n.nextPull = nil, 0, now
		}
		if len(n.missing) == 0 || n.tries > maxTries/2 {
			n.pulling, n.synced, n.lastPull = false, true, now
			return
		}
	}
	if now.Before(n.nextPull) {
		return
	}
	n.nextPull = now.Add(n.timeout(n.tries))
	n.tries++
	if n.listing {
		e.send(n, append(e.message(msgList), n.after[:]...))
		return
	}
	msg := e.message(msgRequest)
	n.requested = make(map[lsaID]bool)
	for id := range n.missing {
		if len(n.requested) == requestBatch {
			break
		}
		n.requested[id] = true
		msg = append(msg, id[:]...)
	}
	e.send(n, msg)
}

func (e *Engine) sendIDs(n *neighbor, after lsaID, now time.Time) {
	msg := append(e.message(msgIDs), after[:]...)
	more := len(msg)
	msg = append(msg, 0)
	for _, id := range sortedIDs(e.db) {
		l := e.db[id]
		if bytes.Compare(id[:], after[:]) <= 0 || !e.current(l, now) {
			continue
		}
		if len(msg)+18 > MaxMessage {
			msg[more] = 1
			break
		}
		msg = append(msg, id[:]...)
		msg = be.AppendUint64(msg, l.seq)
	}
	e.send(n, msg)
}

func (e *Engine) receiveIDs(n *neighbor, r *reader, now time.Time) error {
	after, more := r.id(), r.u8() != 0
	if !n.pulling || !n.listing || after != n.after {
		return r.err
	}
	for len(r.b) > 0 {
		id, seq := r.id(), r.u64()
		if l := e.db[id]; l == nil || l.seq < seq {
			n.missing[id] = seq
		}
		n.after = id
	}
	if r.err != nil {
		return r.err
	}
	n.listing = more && n.after != after
	n.tries, n.nextPull = 0, now
	e.pull(n, now)
	e.publish(now)
	e.retransmit(now)
	return nil
}

// ---- results

// Result is what this node knows about the network.
type Result struct {
	Routes mtypes.NextHopTable
	// Peers are the nodes this node may connect to. Announced is false if no other node has a
	// connection with it.
	Peers []KnownPeer
	// External are the addresses of this node which others see.
	External []Endpoint
}

type KnownPeer struct {
	Peer
	Local     []Endpoint // what the node itself says
	Announced bool
}

// Result returns nil if nothing has changed since the last call.
func (e *Engine) Result() *Result {
	e.mu.Lock()
	if !e.changed {
		e.mu.Unlock()
		return nil
	}
	e.changed = false
	known := []Peer{{ID: e.Node, Key: e.Public}}
	for _, n := range e.neighbors {
		known = append(known, Peer{ID: n.ID, Key: n.Key})
	}
	db := make(map[lsaID]*entry, len(e.db)) // entries don't change
	for id, l := range e.db {
		db[id] = l
	}
	e.mu.Unlock()

	nodes := members(known, db)
	res := &Result{Routes: routes(nodes)}
	for _, m := range nodes {
		if m.ID != e.Node {
			res.Peers = append(res.Peers, KnownPeer{m.Peer, m.local, m.announced})
		} else {
			res.External = m.Endpoints
		}
	}
	return res
}
