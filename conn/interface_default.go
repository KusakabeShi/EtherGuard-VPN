//go:build !linux && !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"errors"
	"syscall"

	wgconn "golang.zx2c4.com/wireguard/conn"
)

func bindToInterface(string) func(string, string, syscall.RawConn) error { return nil }

func bindOpenedToInterface(*wgconn.StdNetBind, bool, int) error {
	return errors.New("binding an uplink to an interface is not supported on this system, use Bind")
}
