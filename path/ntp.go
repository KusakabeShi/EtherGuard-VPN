package path

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/beevik/ntp"
)

const (
	ntpMinInterval = 64 * time.Second
	// A smaller correction means that the clock is stable, so it is checked less often.
	ntpStable = 5 * time.Millisecond
	// Small corrections are spread over time, as one-way latencies are only comparable if the
	// clocks don't jump. Larger ones are only necessary after a suspend.
	ntpMaxSlew = 100 * time.Millisecond
	ntpSlewPPM = 500
)

// ntpClock is a clock which isn't affected by changes of the system time.
type ntpClock struct {
	info     mtypes.NTPInfo
	log      bool
	start    time.Time
	interval time.Duration

	mu     sync.Mutex
	synced bool
	offset time.Duration // from the monotonic clock
	rest   time.Duration // part of offset which wasn't applied at the time since
	since  time.Time
}

func newNTPClock(info mtypes.NTPInfo, log bool) *ntpClock {
	c := &ntpClock{info: info, log: log, start: time.Now(), interval: ntpMinInterval}
	if !info.UseNTP || len(info.Servers) == 0 {
		c.logf("NTP sync disabled")
		return c
	}
	servers := c.sync(info.Servers)
	go func() {
		for {
			time.Sleep(c.interval)
			best := servers
			if info.MaxServerUse > 0 && len(best) > info.MaxServerUse {
				best = best[:info.MaxServerUse]
			}
			if c.sync(best) == nil { // all failed
				servers = info.Servers
			}
		}
	}()
	return c
}

func (c *ntpClock) logf(format string, args ...any) {
	if c.log {
		fmt.Printf("NTP: "+format+"\n", args...)
	}
}

func (c *ntpClock) monotonic(now time.Time) time.Time {
	return c.start.Round(0).Add(now.Sub(c.start))
}

func (c *ntpClock) now() time.Time {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.monotonic(now).Add(c.offset - c.remaining(now))
}

// remaining returns the part of offset which isn't applied yet.
func (c *ntpClock) remaining(now time.Time) time.Duration {
	done := now.Sub(c.since) * ntpSlewPPM / 1e6
	if c.rest > 0 {
		return max(c.rest-done, 0)
	}
	return min(c.rest+done, 0)
}

func (c *ntpClock) set(offset time.Duration, now time.Time) (correction time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	correction = offset - (c.offset - c.remaining(now))
	c.rest = correction
	if !c.synced || correction.Abs() > ntpMaxSlew {
		c.rest = 0
	}
	c.synced, c.offset, c.since = true, offset, now
	return
}

// sync asks the servers. It returns those which answered, the nearest first.
func (c *ntpClock) sync(servers []string) (answered []string) {
	type result struct {
		server      string
		offset, rtt time.Duration
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var results []result
	for _, server := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := ntp.QueryWithOptions(server, ntp.QueryOptions{Timeout: mtypes.S2TD(c.info.NTPTimeout)})
			if err == nil {
				err = r.Validate()
			}
			if err != nil {
				c.logf("server %v failed: %v", server, err)
				return
			}
			now := time.Now()
			offset := r.ClockOffset + now.Round(0).Sub(c.monotonic(now)) // the library uses the system time
			c.logf("server %v offset %v RTT %v", server, offset, r.RTT)
			mu.Lock()
			defer mu.Unlock()
			results = append(results, result{server, offset, r.RTT})
		}()
	}
	wg.Wait()
	if len(results) == 0 {
		c.logf("all servers failed")
		return nil
	}
	sort.Slice(results, func(i, j int) bool { return results[i].rtt < results[j].rtt })
	var offsets []time.Duration
	for i, r := range results {
		answered = append(answered, r.server)
		if c.info.MaxServerUse <= 0 || i < c.info.MaxServerUse {
			offsets = append(offsets, r.offset)
		}
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	correction := c.set(offsets[len(offsets)/2], time.Now())
	if correction.Abs() < ntpStable {
		c.interval *= 2
	} else {
		c.interval /= 2
	}
	c.interval = max(min(c.interval, mtypes.S2TD(c.info.SyncTimeInterval)), ntpMinInterval)
	c.logf("corrected by %v, next sync in %v", correction, c.interval)
	return answered
}
