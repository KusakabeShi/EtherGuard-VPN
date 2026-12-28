/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"net"
	"os"
	"sync"

	wg "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Logger = wg.Logger

const (
	LogLevelSilent  = wg.LogLevelSilent
	LogLevelError   = wg.LogLevelError
	LogLevelVerbose = wg.LogLevelVerbose
)

func NewLogger(level int, prepend string) *Logger { return wg.NewLogger(level, prepend) }

// packetOffset is where the EgHeader starts in the buffers of wireguard-go.
const packetOffset = wg.MessageTransportOffsetContent

// noTUN takes the place of the TUN device in wireguard-go. Packets go through wg.LinkHandler instead.
type noTUN struct {
	closed chan struct{}
	events chan tun.Event
	once   sync.Once
	mtu    int
}

func newNoTUN(mtu int) *noTUN {
	return &noTUN{closed: make(chan struct{}), events: make(chan tun.Event), mtu: mtu}
}

func (t *noTUN) Read([][]byte, []int, int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}
func (t *noTUN) Write([][]byte, int) (int, error) { return 0, net.ErrClosed }
func (t *noTUN) File() *os.File                   { return nil }
func (t *noTUN) MTU() (int, error)                { return t.mtu, nil } // only limits the padding
func (t *noTUN) Name() (string, error)            { return "", nil }
func (t *noTUN) Events() <-chan tun.Event         { return t.events }
func (t *noTUN) BatchSize() int                   { return 1 }
func (t *noTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
