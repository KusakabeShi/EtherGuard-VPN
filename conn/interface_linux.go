/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"syscall"

	"golang.org/x/sys/unix"
	wgconn "golang.zx2c4.com/wireguard/conn"
)

// bindToInterface has to run before bind(2), so that several uplinks can listen on the same port.
func bindToInterface(name string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var operr error
		if err := c.Control(func(fd uintptr) { operr = unix.BindToDevice(int(fd), name) }); err != nil {
			return err
		}
		return operr
	}
}

func bindOpenedToInterface(*wgconn.StdNetBind, bool, int) error { return nil }
