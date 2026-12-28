/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// Both directions of a link are measured with clocks that differ by an hour.
func TestLinkQuality(t *testing.T) {
	s, err := newLinkSettings(&mtypes.LinkSelectInfo{})
	if err != nil {
		t.Fatal(err)
	}
	var here, there linkQuality
	now := time.Now()
	const offset, latency = int64(3600e6), int64(20000)
	probe := func(arrives, returns bool) {
		now = now.Add(time.Second)
		msg := here.request(now)
		if arrives {
			reply := there.answer(msg, int64(uint64(msg[5])<<56|uint64(msg[6])<<48|uint64(msg[7])<<40|uint64(msg[8])<<32|uint64(msg[9])<<24|uint64(msg[10])<<16|uint64(msg[11])<<8|uint64(msg[12]))+offset+latency)
			if returns {
				here.answered(append(reply, 0, 0, 0), now, s.filterRadius) // WireGuard adds padding
			}
		}
	}
	for range 5 {
		probe(true, true)
	}
	if cost, ok := here.cost(&s); !ok || cost != offset+latency {
		t.Errorf("cost %v %v", cost, ok)
	}
	// Only probes which didn't arrive count as lost.
	for i := range 95 {
		probe(i%10 != 0, i%10 != 5)
	}
	if here.loss < 5 || here.loss > 15 || here.down.Load() {
		t.Errorf("loss %v down %v", here.loss, here.down.Load())
	}
	if cost, _ := here.cost(&s); cost != offset+latency+int64(here.loss*float64(s.lossPenalty)) {
		t.Errorf("cost %v with loss %v", cost, here.loss)
	}
	for range probeMisses {
		probe(true, false)
	}
	if here.down.Load() {
		t.Error("down too early")
	}
	probe(false, false)
	if !here.down.Load() || here.flaps != 1 {
		t.Error("not down")
	}
	probe(true, true)
	if here.down.Load() {
		t.Error("still down")
	}
	// The hold time doubles because of the failure, and starts again when the link is worse.
	if here.better(true, now, 10*time.Second) || here.better(true, now.Add(19*time.Second), 10*time.Second) {
		t.Error("too early")
	}
	if !here.better(true, now.Add(20*time.Second), 10*time.Second) {
		t.Error("too late")
	}
	here.better(false, now.Add(21*time.Second), 0)
	if here.better(true, now.Add(22*time.Second), 10*time.Second) {
		t.Error("didn't start again")
	}
	if !here.better(true, now.Add(flapForget+time.Hour), 10*time.Second) {
		t.Error("never")
	}
	// The peer has started again: old bits are not a loss.
	there = linkQuality{}
	probe(true, true)
	if here.loss != 0 {
		t.Errorf("loss %v after a restart of the peer", here.loss)
	}
}

func TestDuplicates(t *testing.T) {
	var d duplicates
	seen := make(map[uint64]bool)
	for start := range 3 {
		s := newSequence()
		s.random = uint64(start) << 48 // also 0
		var window []uint64
		for range 5000 {
			seq := s.next()
			window = append(window, seq, seq)
			rand.Shuffle(len(window), func(i, j int) { window[i], window[j] = window[j], window[i] })
			for len(window) > 200 {
				seq, window = window[0], window[1:]
				if d.isNew(seq) == seen[seq] {
					t.Fatalf("%x: seen %v", seq, seen[seq])
				}
				seen[seq] = true
			}
		}
	}
}

func TestLinkModes(t *testing.T) {
	for mode, want := range map[string]bool{"": false, "auto": false, "redundant": true} {
		s, err := newLinkSettings(&mtypes.LinkSelectInfo{Mode: mode})
		if err != nil || s.redundant != want {
			t.Errorf("%q: %v %v", mode, s.redundant, err)
		}
	}
	if _, err := newLinkSettings(&mtypes.LinkSelectInfo{Mode: "both"}); err == nil {
		t.Error("accepted an unknown mode")
	}
}

// Every frame is sent on two links and delivered once.
func TestRedundantLinks(t *testing.T) {
	nh := mtypes.NextHopTable{1: {2: 2}, 2: {1: 1}}
	config := &mtypes.EdgeConfig{NodeID: 1, DefaultTTL: 10}
	config.LinkSelect.Mode = mtypes.LinkRedundant
	config.LinkSelect.ProbeInterval = 0.1
	a := newConfiguredNode(t, config, loopbackUplinks(1, 2), nh)
	b := newTestNode(t, 2, loopbackUplinks(1, 5), nh)
	b.know(t, a, NoisePresharedKey{}, false)
	atA := a.know(t, b, NoisePresharedKey{}, true)
	// Until all links are connected, the two may share an ISP.
	waitFor(t, "a second link which shares no ISP with the first one", func() bool {
		first, second := atA.pickLink(), atA.second.Load()
		return first != nil && second != nil && first.Local.ISP() != second.Local.ISP() && first.Remote.ISP() != second.Remote.ISP()
	})
	exchange(t, "first frame", 0xff, a, b)
	time.Sleep(50 * time.Millisecond)
	for len(b.tap.out) > 0 {
		<-b.tap.out
	}
	const frames = 90
	for i := range uint32(frames) {
		a.tap.in <- frame(2, 1, i)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(b.tap.out); n != frames {
		t.Errorf("%d of %d frames", n, frames)
	}
	if atA.sequence.last.Load() < frames {
		t.Error("they weren't sent on two links")
	}
}
