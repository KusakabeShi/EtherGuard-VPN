//go:build linux || darwin || freebsd || openbsd

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2021-2026 Kusakabe Si. All Rights Reserved.
 */

package ipc

// SetSocketDirectory is an EtherGuard addition. It must be called before UAPIOpen.
func SetSocketDirectory(path string) {
	socketDirectory = path
}
