/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
)

const AfPerferVal = 10000

type endpoint_tryitem struct {
	URL      string
	lastTry  time.Time
	firstTry time.Time
}

type endpoint_trylist struct {
	sync.RWMutex
	timeout      time.Duration
	enabledAf    conn.EnabledAf
	peer         *Peer
	trymap_super map[string]*endpoint_tryitem
	trymap_p2p   map[string]*endpoint_tryitem
}

func NewEndpoint_trylist(peer *Peer, timeout time.Duration, enabledAf conn.EnabledAf) *endpoint_trylist {
	return &endpoint_trylist{
		timeout:      timeout,
		peer:         peer,
		enabledAf:    enabledAf,
		trymap_super: make(map[string]*endpoint_tryitem),
		trymap_p2p:   make(map[string]*endpoint_tryitem),
	}
}

func (et *endpoint_trylist) UpdateSuper(urls mtypes.API_connurl, UseLocalIP bool, AfPerfer int) {
	et.Lock()
	defer et.Unlock()
	newmap_super := make(map[string]*endpoint_tryitem)
	if urls.IsEmpty() {
		if et.peer.device.LogLevel.LogInternal {
			fmt.Printf("Internal: Peer %v : Reset trylist(super) %v\n", et.peer.ID.ToString(), "nil")
		}
	}
	for url, it := range urls.GetList(UseLocalIP) {
		if url == "" {
			continue
		}
		addr, _, err := conn.LookupIP(url, et.enabledAf, AfPerfer)
		switch AfPerfer {
		case 4:
			if addr == "udp4" {
				it = it - AfPerferVal
			}
		case 6:
			if addr == "udp6" {
				it = it - AfPerferVal
			}
		}
		if err != nil {
			if et.peer.device.LogLevel.LogInternal {
				fmt.Printf("Internal: Peer %v : Update trylist(super) %v error: %v\n", et.peer.ID.ToString(), url, err)
			}
			continue
		}
		if val, ok := et.trymap_super[url]; ok {
			if et.peer.device.LogLevel.LogInternal {
				fmt.Printf("Internal: Peer %v : Update trylist(super) %v\n", et.peer.ID.ToString(), url)
			}
			newmap_super[url] = val
		} else {
			if et.peer.device.LogLevel.LogInternal {
				fmt.Printf("Internal: Peer %v : New trylist(super) %v\n", et.peer.ID.ToString(), url)
			}
			newmap_super[url] = &endpoint_tryitem{
				URL:      url,
				lastTry:  time.Time{}.Add(mtypes.S2TD(AfPerferVal)).Add(mtypes.S2TD(it)),
				firstTry: time.Time{},
			}
		}
	}
	et.trymap_super = newmap_super
}

func (et *endpoint_trylist) UpdateP2P(url string) {
	_, _, err := conn.LookupIP(url, et.enabledAf, 0)
	if err != nil {
		return
	}
	et.Lock()
	defer et.Unlock()
	if _, ok := et.trymap_p2p[url]; !ok {
		if et.peer.device.LogLevel.LogInternal {
			fmt.Printf("Internal: Peer %v : Add trylist(p2p) %v\n", et.peer.ID.ToString(), url)
		}
		et.trymap_p2p[url] = &endpoint_tryitem{
			URL:      url,
			lastTry:  time.Now(),
			firstTry: time.Time{},
		}
	}
}

func (et *endpoint_trylist) Delete(url string) {
	et.Lock()
	defer et.Unlock()
	delete(et.trymap_super, url)
	delete(et.trymap_p2p, url)
}

func (et *endpoint_trylist) GetNextTry() (bool, string) {
	et.Lock()
	defer et.Unlock()
	var smallest *endpoint_tryitem
	FastTry := true
	for _, v := range et.trymap_super {
		if smallest == nil || smallest.lastTry.After(v.lastTry) {
			smallest = v
		}
	}
	for url, v := range et.trymap_p2p {
		if v.firstTry.After(time.Time{}) && v.firstTry.Add(et.timeout).Before(time.Now()) {
			if et.peer.device.LogLevel.LogInternal {
				fmt.Printf("Internal: Peer %v : Delete trylist(p2p) %v\n", et.peer.ID.ToString(), url)
			}
			delete(et.trymap_p2p, url)
		}
		if smallest == nil || smallest.lastTry.After(v.lastTry) {
			smallest = v
		}
	}
	if smallest == nil {
		return false, ""
	}
	smallest.lastTry = time.Now()
	if !smallest.firstTry.After(time.Time{}) {
		smallest.firstTry = time.Now()
	}
	if smallest.firstTry.Add(et.timeout).Before(time.Now()) {
		FastTry = false
	}
	return FastTry, smallest.URL
}

type filterwindow struct {
	sync.RWMutex
	device  *Device
	size    int
	element []float64
	value   float64
}

func (f *filterwindow) Push(e float64) float64 {
	f.Resize(f.device.SuperConfig.DampingFilterRadius*2 + 1)
	f.Lock()
	defer f.Unlock()
	if f.size < 3 || e >= mtypes.Infinity {
		f.value = e
		return f.value
	}
	f.element = append(f.element, e)
	if len(f.element) > f.size {
		f.element = f.element[1:]
	}
	elemlen := len(f.element)
	window := f.element
	if elemlen%2 == 0 {
		window = window[1:]
		elemlen -= 1
	}
	if elemlen < 3 {
		f.value = e
		return f.value
	}
	f.value = f.filter(window, 2)

	return f.value
}

func (f *filterwindow) filter(w []float64, lr int) float64 { // find the medium
	elemlen := len(w)
	if elemlen == 0 {
		return mtypes.Infinity
	}
	if elemlen%2 == 0 {
		switch lr {
		case 1:
			w = w[:len(w)-1]
		case 2:
			w = w[1:]
		}
		elemlen -= 1
	}
	if elemlen < 3 {
		return w[0]
	}
	pivot := ((elemlen + 1) / 2) - 1
	w2 := make([]float64, elemlen)
	copy(w2, w)
	sort.Float64s(w2)
	return w2[pivot]
}

func (f *filterwindow) Resize(s uint64) {
	size := int(s)
	f.Lock()
	defer f.Unlock()
	if f.size == size {
		return
	}
	f.size = size
	elemlen := len(f.element)
	if elemlen > f.size {
		f.element = f.element[elemlen-size:]
	}
}

func (f *filterwindow) GetVal() float64 {
	f.RLock()
	defer f.RUnlock()
	return f.value
}
