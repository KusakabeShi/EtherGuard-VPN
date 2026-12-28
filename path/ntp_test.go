package path

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

func TestClockDoesNotJump(t *testing.T) {
	start := time.Now()
	c := &ntpClock{start: start}
	at := func(d time.Duration) time.Duration { // applied correction
		return c.offset - c.remaining(start.Add(d))
	}
	c.set(time.Hour, start)
	if at(0) != time.Hour {
		t.Error("the first result has to be used at once")
	}
	c.set(time.Hour+50*time.Millisecond, start.Add(time.Second))
	if d := at(time.Second); d != time.Hour {
		t.Errorf("jumped to %v", d)
	}
	if d := at(11*time.Second) - time.Hour; d != 5*time.Millisecond {
		t.Errorf("%v after 10 s", d)
	}
	c.set(time.Hour-20*time.Millisecond, start.Add(11*time.Second)) // before the last one was complete
	if d := at(11*time.Second) - time.Hour; d != 5*time.Millisecond {
		t.Errorf("jumped to %v", d)
	}
	if d := at(1000*time.Second) - time.Hour; d != -20*time.Millisecond {
		t.Errorf("%v at the end", d)
	}
	c.set(2*time.Hour, start.Add(1000*time.Second))
	if d := at(1000 * time.Second); d != 2*time.Hour {
		t.Errorf("%v after a suspend", d)
	}
}

func TestSupernodeRoutesReturn(t *testing.T) {
	super := mtypes.NextHopTable{1: {2: 3}}
	p2p := mtypes.NextHopTable{1: {2: 2}}
	g, err := NewGraph(3, false, mtypes.GraphRecalculateSetting{}, mtypes.NTPInfo{}, mtypes.LoggerInfo{})
	if err != nil {
		t.Fatal(err)
	}
	g.SuperNodeInfoTimeout = time.Hour
	g.SetNHTable(super)
	g.SetP2PRoutes(p2p)
	if g.Next(1, 2) != 3 {
		t.Error("P2P replaced valid routes")
	}
	g.nhTableExpire = time.Now().Add(-time.Second)
	g.SetP2PRoutes(p2p)
	if g.Next(1, 2) != 2 {
		t.Error("P2P didn't take over")
	}
	g.RenewNHTable() // the supernode is back with the same table
	if g.Next(1, 2) != 3 || !g.HasSuperRoutes() {
		t.Error("routes of the supernode weren't restored")
	}
}

// A server whose clock is one hour ahead.
func TestSyncWithServer(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 48 {
				continue
			}
			now := time.Now().Add(time.Hour)
			stamp := uint64(now.Unix()+2208988800)<<32 | uint64(now.Nanosecond())<<32/1e9
			reply := make([]byte, 48)
			reply[0], reply[1] = 4<<3|4, 1 // version 4, server, stratum 1
			copy(reply[24:32], buf[40:48])
			binary.BigEndian.PutUint64(reply[16:], stamp)
			binary.BigEndian.PutUint64(reply[32:], stamp)
			binary.BigEndian.PutUint64(reply[40:], stamp)
			server.WriteTo(reply, addr)
		}
	}()
	c := newNTPClock(mtypes.NTPInfo{UseNTP: true, MaxServerUse: 2, SyncTimeInterval: 3600, NTPTimeout: 1,
		Servers: []string{"127.0.0.1:1", server.LocalAddr().String()}}, false)
	if d := c.now().Sub(time.Now().Round(0)) - time.Hour; d.Abs() > 50*time.Millisecond {
		t.Errorf("wrong by %v", d)
	}
}
