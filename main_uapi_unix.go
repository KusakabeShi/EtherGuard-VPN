//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package main

import (
	"net"
	"os"
	"strconv"

	"golang.zx2c4.com/wireguard/ipc"
)

func setUAPIDirectory(path string) { ipc.SetSocketDirectory(path) }

func listenUAPI(interfaceName string) (net.Listener, error) {
	var file *os.File
	if uapiFdStr := os.Getenv(ENV_EG_UAPI_FD); uapiFdStr != "" {
		// use supplied fd
		fd, err := strconv.ParseUint(uapiFdStr, 10, 32)
		if err != nil {
			return nil, err
		}
		file = os.NewFile(uintptr(fd), "")
	} else {
		var err error
		if file, err = ipc.UAPIOpen(interfaceName); err != nil {
			return nil, err
		}
	}
	return ipc.UAPIListen(interfaceName, file)
}
