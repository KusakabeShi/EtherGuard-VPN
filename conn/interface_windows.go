/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"syscall"

	wgconn "golang.zx2c4.com/wireguard/conn"
)

func bindToInterface(string) func(string, string, syscall.RawConn) error { return nil }

func bindOpenedToInterface(bind *wgconn.StdNetBind, ipv6 bool, ifindex int) error {
	if ipv6 {
		return bind.BindSocketToInterface6(uint32(ifindex), false)
	}
	return bind.BindSocketToInterface4(uint32(ifindex), false)
}
