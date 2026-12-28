/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

// pair connects two sessions in virtual time.
type pair struct {
	t      *testing.T
	rnd    *rand.Rand
	now    time.Time
	side   [2]*Session
	wires  []packet
	delay  time.Duration
	jitter time.Duration
	loss   float64
	sent   int
}

type packet struct {
	at  time.Time
	to  int
	msg []byte
}

const step = 10 * time.Millisecond

func (p *pair) send(to int, msgs ...[]byte) {
	for _, msg := range msgs {
		if len(msg) > MaxMessage {
			p.t.Fatalf("message with %d bytes: %.300s", len(msg), Describe(msg))
		}
		p.sent++
		msg = append(msg, make([]byte, -len(msg)&15)...) // like WireGuard
		for p.rnd.Float64() >= p.loss {
			delay := p.delay + time.Duration(p.rnd.Float64()*float64(p.jitter))
			p.wires = append(p.wires, packet{p.now.Add(delay), to, msg})
			if p.rnd.Float64() > 0.05 { // some arrive twice
				break
			}
		}
	}
}

func (p *pair) run(d time.Duration) {
	for end := p.now.Add(d); p.now.Before(end); p.now = p.now.Add(step) {
		var later, arrived []packet
		for _, w := range p.wires {
			if w.at.After(p.now) {
				later = append(later, w)
			} else {
				arrived = append(arrived, w)
			}
		}
		p.wires = later
		for _, w := range arrived {
			replies, err := p.side[w.to].Receive(w.msg, p.now)
			if err != nil {
				p.t.Error(err)
			}
			p.send(1-w.to, replies...)
		}
		if tick := p.now.UnixMilli(); tick%100 == 0 {
			if tick%5000 == 0 {
				p.send(1, p.side[0].Hello())
			}
			for i, s := range p.side {
				p.send(1-i, s.Tick(p.now)...)
			}
		}
	}
}

func newPair(t *testing.T, seed int64) *pair {
	p := &pair{t: t, rnd: rand.New(rand.NewSource(seed)), now: time.Unix(1.8e9, 0), delay: 20 * time.Millisecond}
	p.side[0], p.side[1] = newEdge(), newSuper()
	return p
}

func newEdge() *Session {
	return NewSession([2]uint8{0, 4}, 1<<22, KindParams, KindPeers, KindPSKs, KindRoutes)
}
func newSuper() *Session { return NewSession([2]uint8{0, 4}, 1<<20, KindReport) }

func mustObject(t *testing.T, v any) *Object {
	o, err := NewObject(v)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (p *pair) mustHave(side int, kind Kind, want any) {
	p.t.Helper()
	got, ok := p.side[side].Take(kind)
	wanted, _ := json.Marshal(want)
	if !ok || !bytes.Equal(got, wanted) {
		p.t.Errorf("%v at side %d: got %.80q instead of %.80q", kind, side, got, wanted)
	}
}

func random(rnd *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rnd.Read(b)
	return b
}

func TestSession(t *testing.T) {
	for _, loss := range []float64{0, 0.3} {
		p := newPair(t, 1)
		p.loss, p.jitter = loss, 30*time.Millisecond
		patience := 500 * time.Millisecond
		if loss > 0 {
			patience = 20 * time.Second
		}
		big := random(p.rnd, 200_000)
		p.side[1].Offer(KindParams, mustObject(t, "params"))
		p.side[1].Offer(KindRoutes, mustObject(t, big))
		p.side[0].Offer(KindReport, mustObject(t, "report"))
		p.run(patience * 4)
		p.mustHave(0, KindParams, "params")
		p.mustHave(0, KindRoutes, big)
		p.mustHave(1, KindReport, "report")
		if _, ok := p.side[0].Take(KindRoutes); ok {
			t.Error("the same object arrived twice")
		}

		// A new version arrives without a Hello from the edge.
		p.side[1].Offer(KindPeers, mustObject(t, "peers"))
		p.side[1].SetStatus(Status{Edges: 7})
		p.run(patience)
		p.mustHave(0, KindPeers, "peers")
		if status, _ := p.side[0].Remote(); status.Edges != 7 {
			t.Errorf("status: %+v", status)
		}

		// If it changes during the download, only the last one matters.
		for i := 0; i < 5; i++ {
			big = random(p.rnd, 200_000)
			p.side[1].Offer(KindRoutes, mustObject(t, big))
			p.run(150 * time.Millisecond)
		}
		p.run(patience * 4)
		p.mustHave(0, KindRoutes, big)

		// Nothing is sent again without a change.
		p.run(20 * time.Second)
		p.sent = 0
		p.run(20 * time.Second)
		if p.sent > 10 {
			t.Errorf("%d messages in 20 seconds", p.sent)
		}

		// Restart of the supernode, then of the edge.
		p.side[1] = newSuper()
		p.side[1].Offer(KindRoutes, mustObject(t, big))
		p.run(6*time.Second + patience)
		if _, ok := p.side[0].Take(KindRoutes); ok {
			t.Error("the edge had this version already")
		}
		p.mustHave(1, KindReport, "report")
		if !p.side[1].RemoteHas(KindRoutes) || p.side[1].RemoteHas(KindReport) {
			t.Error("RemoteHas is wrong")
		}
		p.side[0] = newEdge()
		p.run(6*time.Second + 4*patience)
		p.mustHave(0, KindRoutes, big)
	}
}

func TestSessionSilence(t *testing.T) {
	p := newPair(t, 2)
	p.side[1].Offer(KindParams, mustObject(t, "params"))
	if msgs := p.side[1].Tick(p.now); msgs != nil {
		t.Error("the supernode sends something to an edge which was never there")
	}
	p.run(time.Second)
	p.loss = 1
	p.side[1].Offer(KindParams, mustObject(t, "new"))
	p.run(5 * time.Minute)
	p.sent = 0
	for i := 0; i < 600; i++ {
		p.now = p.now.Add(100 * time.Millisecond)
		p.send(0, p.side[1].Tick(p.now)...)
	}
	if p.sent != 0 {
		t.Errorf("%d messages to a dead edge", p.sent)
	}
	p.loss = 0
	p.run(6 * time.Second)
	p.mustHave(0, KindParams, "new")
}

func TestSessionLimits(t *testing.T) {
	p := newPair(t, 3)
	p.side[0].Offer(KindReport, mustObject(t, random(p.rnd, 1<<21)))
	p.side[0].Offer(KindRoutes, mustObject(t, "an edge can't change the routes"))
	p.run(5 * time.Second)
	if _, ok := p.side[1].Take(KindReport); ok {
		t.Error("accepted an object which is too long")
	}
	if _, ok := p.side[1].Take(KindRoutes); ok {
		t.Error("accepted an object of the wrong kind")
	}
	if _, err := decode(mustObject(t, make([]int, 1<<20)).wire, mustObject(t, make([]int, 1<<20)).version, 1000); err == nil {
		t.Error("accepted an object which is too long after decompression")
	}
	other := NewSession([2]uint8{0, 5}, 1<<20)
	var v VersionError
	if _, err := other.Receive(p.side[0].Hello(), p.now); !errors.As(err, &v) || v.Remote != [2]uint8{0, 4} {
		t.Errorf("version: %v", err)
	}
}

func TestRoutes(t *testing.T) {
	table := mtypes.NextHopTable{1: {2: 2, 300: 2}, 2: {1: 1, 300: 300}, 300: {1: 2, 2: 2}, 7: {}}
	r := NewRoutes(table)
	got, err := r.Table()
	if err != nil || !reflect.DeepEqual(got, table) {
		t.Errorf("got %v, %v", got, err)
	}
	r.Next[0][0] = 9
	if _, err := r.Table(); err == nil {
		t.Error("accepted an invalid index")
	}
}

func FuzzReceive(f *testing.F) {
	s := newSuper()
	f.Add(s.Hello())
	f.Add(s.chunk(KindReport, &Object{1, []byte("0x")}, 0))
	f.Add(s.jsonMessage(msgGet, get{KindParams, 1, []uint16{0, 1}}))
	f.Fuzz(func(t *testing.T, msg []byte) {
		s := newSuper()
		s.Offer(KindParams, &Object{1, []byte("0params")})
		s.Receive(s.jsonMessage(msgHello, hello{Session: 1, Offers: []ref{{Kind: KindReport, Version: 1, Size: 2}}}), time.Now())
		s.Receive(msg, time.Now())
		s.Tick(time.Now())
		Describe(msg)
	})
}
