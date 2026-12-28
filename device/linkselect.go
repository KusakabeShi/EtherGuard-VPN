/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/replay"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/path"
)

// If two nodes have several links between them, both probe all of them. The answer to a probe tells
// when it arrived and which of the previous ones did, so each node knows the one-way latency and the
// loss of what it sends. The latency contains the difference between the two clocks, but that is the
// same for all links, so they can be compared.

const (
	probeRequest = 1 // type, seq (4), time of sending (8)
	probeReply   = 2 // type, seq (4), time of sending (8), time of arrival (8), clock (4), received (8), known (1)

	probeRequestLen = 13
	probeReplyLen   = 34

	probeMisses     = 3 // a link is down after so many probes without answer
	probeMinSamples = 3
	probeIdleFactor = 5 // probe less often if there is no traffic
	trafficTimeout  = 10 * time.Second
	flapForget      = 10 * time.Minute
	maxHoldTime     = 10 * time.Minute

	// Redundant packets have a sequence number after the EgHeader: random (2 bytes), counter (6 bytes)
	sequenceLen     = 8
	sequenceCounter = 1<<48 - 1
)

// linkClock is only compared with itself, so it doesn't need the right time. It must not jump.
var linkClock = struct {
	start time.Time
	id    uint32 // changes with every start
}{time.Now(), rand.Uint32()}

func linkClockNow() int64 { return time.Since(linkClock.start).Microseconds() }

type linkSettings struct {
	redundant    bool
	interval     time.Duration
	tolerance    int64 // µs
	lossPenalty  int64 // µs for each percent
	hold         time.Duration
	filterRadius int
}

func newLinkSettings(c *mtypes.LinkSelectInfo) (s linkSettings, err error) {
	orDefault := func(v, d float64) float64 {
		if v > 0 {
			return v
		}
		return d
	}
	s.interval = max(mtypes.S2TD(orDefault(c.ProbeInterval, 1)), 50*time.Millisecond)
	s.tolerance = int64(orDefault(c.Tolerance, 5) * 1000)
	s.lossPenalty = int64(orDefault(c.LossPenalty, 10) * 1000)
	s.hold = mtypes.S2TD(orDefault(c.HoldTime, 10))
	s.filterRadius = int(min(orDefault(float64(c.DampingFilterRadius), 4), 100))
	s.redundant, err = isRedundant(c.Mode, false)
	return
}

func isRedundant(mode string, unset bool) (bool, error) {
	switch mode {
	case "":
		return unset, nil
	case mtypes.LinkAuto:
		return false, nil
	case mtypes.LinkRedundant:
		return true, nil
	}
	return false, fmt.Errorf("unknown link mode %q, it has to be %v or %v", mode, mtypes.LinkAuto, mtypes.LinkRedundant)
}

// linkQuality is what the probes say about a link.
type linkQuality struct {
	mu        sync.Mutex
	seq       uint32
	misses    int       // probes since the last answer
	missSince time.Time // when the first of them was sent
	lastReply time.Time
	clock     uint32  // of the peer
	latencies []int64 // µs, for sending, with the difference of the clocks
	loss      float64 // percent, for sending

	flaps       int
	lastFlap    time.Time
	betterSince time.Time // better than the active link since then

	// probes of the peer
	peerSeq      uint32
	peerReceived uint64 // bit n: peerSeq-n arrived
	peerKnown    uint8  // how many bits are valid

	down atomic.Bool
}

// request returns the next probe to send.
func (q *linkQuality) request(now time.Time) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.misses == 0 {
		q.missSince = now
	}
	if q.misses++; q.misses > probeMisses && !q.down.Load() {
		q.fail(now)
	}
	q.seq++
	msg := binary.BigEndian.AppendUint32([]byte{probeRequest}, q.seq)
	return binary.BigEndian.AppendUint64(msg, uint64(linkClockNow()))
}

func (q *linkQuality) fail(now time.Time) {
	q.flaps -= min(int(now.Sub(q.lastFlap)/flapForget), q.flaps)
	q.flaps++
	q.lastFlap = now
	q.latencies, q.betterSince = nil, time.Time{}
	q.down.Store(true)
}

// answer returns the reply to a probe of the peer.
func (q *linkQuality) answer(msg []byte, received int64) []byte {
	seq := binary.BigEndian.Uint32(msg[1:])
	q.mu.Lock()
	defer q.mu.Unlock()
	if ahead := int32(seq - q.peerSeq); q.peerKnown > 0 && ahead > 0 && ahead < 64 {
		q.peerReceived = q.peerReceived<<ahead | 1
		q.peerKnown = uint8(min(int32(q.peerKnown)+ahead, 64))
		q.peerSeq = seq
	} else if q.peerKnown > 0 && ahead <= 0 && ahead > -64 {
		q.peerReceived |= 1 << -ahead // late
	} else {
		q.peerSeq, q.peerReceived, q.peerKnown = seq, 1, 1
	}
	reply := append([]byte{probeReply}, msg[1:probeRequestLen]...)
	reply = binary.BigEndian.AppendUint64(reply, uint64(received))
	reply = binary.BigEndian.AppendUint32(reply, linkClock.id)
	reply = binary.BigEndian.AppendUint64(reply, q.peerReceived)
	return append(reply, q.peerKnown)
}

// answered evaluates a reply of the peer.
func (q *linkQuality) answered(msg []byte, now time.Time, radius int) {
	seq := binary.BigEndian.Uint32(msg[1:])
	latency := int64(binary.BigEndian.Uint64(msg[13:])) - int64(binary.BigEndian.Uint64(msg[5:]))
	clock := binary.BigEndian.Uint32(msg[21:])
	received, known := binary.BigEndian.Uint64(msg[25:]), int(min(msg[33], 64))
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.seq-seq > 64 { // too old, or never sent
		return
	}
	if clock != q.clock {
		q.clock, q.latencies = clock, nil
	}
	q.misses, q.lastReply = 0, now
	q.down.Store(false)
	q.latencies = append(q.latencies, latency)
	q.latencies = q.latencies[max(len(q.latencies)-2*radius-1, 0):]
	if known > 0 {
		q.loss = 100 * float64(known-bits.OnesCount64(received<<(64-known))) / float64(known)
	}
}

// cost returns the median of the latency, and the loss in the same unit.
func (q *linkQuality) cost(s *linkSettings) (cost int64, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.latencies) < probeMinSamples {
		return 0, false
	}
	sorted := slices.Sorted(slices.Values(q.latencies))
	return sorted[(len(sorted)-1)/2] + int64(q.loss*float64(s.lossPenalty)), true
}

// better reports whether the link has been better than the active one for long enough. A link which
// failed recently has to wait longer.
func (q *linkQuality) better(isBetter bool, now time.Time, hold time.Duration) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !isBetter {
		q.betterSince = time.Time{}
		return false
	}
	if q.betterSince.IsZero() {
		q.betterSince = now
	}
	flaps := max(q.flaps-int(now.Sub(q.lastFlap)/flapForget), 0)
	return now.Sub(q.betterSince) >= min(hold<<min(flaps, 10), maxHoldTime)
}

// respondedSince reports whether the link works although another one has failed at that time.
func (q *linkQuality) respondedSince(t time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.lastReply.After(t)
}

func (q *linkQuality) failedAt() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.missSince
}

// selection is the state of a peer which is only used by routineProbeLinks.
type selection struct {
	lastProbe   time.Time
	lastTraffic time.Time
	settled     bool // the active link was chosen by its quality
}

// replacement returns the link to use instead of the active one, or nil if there is no usable one.
func (peer *Peer) replacement(active *Link) *Link {
	var failed time.Time
	if active != nil {
		failed = active.quality.failedAt()
	}
	rank := func(link *Link) [3]int64 {
		r := [3]int64{1, int64(link.sharedISPs(active)), 1 << 62}
		if active != nil && link.quality.respondedSince(failed) {
			r[0] = 0
		}
		if cost, ok := link.quality.cost(&peer.settings); ok {
			r[2] = cost
		}
		return r
	}
	var best *Link
	var bestRank [3]int64
	for _, link := range peer.getLinks() {
		if link.usable() {
			if r := rank(link); best == nil || slices.Compare(r[:], bestRank[:]) < 0 {
				best, bestRank = link, r
			}
		}
	}
	return best
}

// selectLinks changes to a better link, and chooses the second one for redundant packets.
func (peer *Peer) selectLinks(now time.Time) {
	s := &peer.settings
	active := peer.active.Load()
	links := peer.getLinks()
	if active == nil || !active.usable() {
		peer.selection.settled = false
		if active = peer.replacement(active); active == nil {
			peer.second.Store(nil)
			return
		}
		peer.setActive(peer.active.Load(), active)
	}
	if current, ok := active.quality.cost(s); ok {
		best, bestCost, measured := active, current, true
		for _, link := range links {
			if link == active || !link.usable() {
				link.quality.better(false, now, 0)
				continue
			}
			cost, ok := link.quality.cost(s)
			measured = measured && ok
			hold := s.hold
			if !peer.selection.settled {
				hold = 0
			}
			if link.quality.better(ok && cost+s.tolerance < current, now, hold) && cost < bestCost {
				best, bestCost = link, cost
			}
		}
		if measured {
			if best != active {
				peer.setActive(active, best)
				active = best
				for _, link := range links {
					link.quality.better(false, now, 0)
				}
			}
			peer.selection.settled = true
		}
	}
	if s.redundant {
		peer.selectSecond(active, links)
	}
}

// selectSecond prefers a link which shares no ISP with the first one.
func (peer *Peer) selectSecond(active *Link, links []*Link) {
	var best *Link
	var bestRank [2]int64
	old := peer.second.Load()
	for _, link := range links {
		if link == active || !link.usable() {
			continue
		}
		r := [2]int64{int64(link.sharedISPs(active)), 1 << 62}
		if cost, ok := link.quality.cost(&peer.settings); ok {
			r[1] = cost
			if link == old {
				r[1] -= peer.settings.tolerance
			}
		}
		if best == nil || slices.Compare(r[:], bestRank[:]) < 0 {
			best, bestRank = link, r
		}
	}
	if best != old {
		peer.second.Store(best)
		if best != nil && peer.device.LogLevel.LogInternal {
			fmt.Printf("Internal: Peer %v : also use link %v endpoint %v\n", peer.ID.ToString(), best, best.dst())
		}
	}
}

func (peer *Peer) setActive(old, link *Link) {
	if peer.active.CompareAndSwap(old, link) && peer.device.LogLevel.LogInternal {
		reason := ""
		if old != nil && old != link && old.usable() {
			a, _ := old.quality.cost(&peer.settings)
			b, _ := link.quality.cost(&peer.settings)
			reason = fmt.Sprintf(", %.1f ms better than %v", float64(a-b)/1000, old)
		}
		fmt.Printf("Internal: Peer %v : use link %v endpoint %v%v\n", peer.ID.ToString(), link, link.dst(), reason)
	}
}

// routineProbeLinks keeps the links of all peers under observation.
func (device *Device) routineProbeLinks() {
	ticker := time.NewTicker(min(device.linkSettings.interval/4, 250*time.Millisecond))
	defer ticker.Stop()
	for ; !device.isClosed.Load(); <-ticker.C {
		now := time.Now()
		for _, peer := range device.edgePeers() {
			peer.probeLinks(now)
		}
	}
}

func (peer *Peer) probeLinks(now time.Time) {
	links := peer.getLinks()
	if len(links) < 2 {
		return // nothing to choose from
	}
	sel := &peer.selection
	if peer.traffic.Swap(false) {
		sel.lastTraffic = now
	}
	fast := now.Sub(sel.lastTraffic) < trafficTimeout || !sel.settled
	if active := peer.active.Load(); active != nil && active.quality.pending(now, peer.settings.interval) {
		fast = true
	}
	interval := peer.settings.interval
	if !fast {
		interval *= probeIdleFactor
	}
	if now.Sub(sel.lastProbe) >= interval {
		sel.lastProbe = now
		for _, link := range links { // all at once, so that drifting clocks don't matter
			if link.wg.Established() {
				peer.device.sendProbe(link, link.quality.request(now))
			}
		}
	}
	peer.selectLinks(now)
}

// pending reports whether the answer to a probe is late.
func (q *linkQuality) pending(now time.Time, interval time.Duration) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.misses > 0 && now.Sub(q.missSince) >= interval
}

func (device *Device) sendProbe(link *Link, msg []byte) {
	buf := make([]byte, path.EgHeaderLen+len(msg))
	header, _ := path.NewEgHeader(buf[:path.EgHeaderLen], device.EdgeConfig.Interface.MTU)
	header.SetSrc(device.ID)
	header.SetDst(link.peer.ID)
	copy(buf[path.EgHeaderLen:], msg)
	device.sendOn(link, path.LinkProbe, 0, buf, 0)
}

func (device *Device) receiveProbe(link *Link, msg []byte) {
	received := linkClockNow()
	switch {
	case len(msg) >= probeRequestLen && msg[0] == probeRequest:
		device.sendProbe(link, link.quality.answer(msg, received))
	case len(msg) >= probeReplyLen && msg[0] == probeReply:
		link.quality.answered(msg, time.Now(), link.peer.settings.filterRadius)
	}
}

// sequence numbers the packets which are sent on two links. A node which has started again uses
// another random part.
type sequence struct {
	random uint64
	last   atomic.Uint64
}

func newSequence() *sequence { return &sequence{random: uint64(rand.Uint32()&0xffff) << 48} }

func (s *sequence) next() uint64 { return s.random | s.last.Add(1)&sequenceCounter }

// duplicates finds packets which have arrived on another link already.
type duplicates struct {
	mu       sync.Mutex
	used     bool
	random   [2]uint64 // the latest one, and the one before
	received [2]replay.Filter
}

func (d *duplicates) isNew(seq uint64) bool {
	random, counter := seq&^uint64(sequenceCounter), seq&sequenceCounter
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.used && random == d.random[0]:
		return d.received[0].ValidateCounter(counter, sequenceCounter)
	case d.used && random == d.random[1]:
		return d.received[1].ValidateCounter(counter, sequenceCounter)
	}
	d.random = [2]uint64{random, d.random[0]}
	d.received[1], d.received[0] = d.received[0], replay.Filter{}
	d.used = true
	return d.received[0].ValidateCounter(counter, sequenceCounter)
}
