/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package main

import (
	"net"

	"golang.zx2c4.com/wireguard/ipc"
)

func setUAPIDirectory(string) {}

func listenUAPI(interfaceName string) (net.Listener, error) {
	return ipc.UAPIListen(interfaceName)
}
