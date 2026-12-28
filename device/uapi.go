/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"bufio"
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/ipc"
)

// IpcHandle answers the "wg" command. It shows every link as a peer, so a public key may appear
// several times. Changes are refused, because wg can't tell which link they are for.
func (device *Device) IpcHandle(socket net.Conn) {
	defer socket.Close()
	reader := bufio.NewReader(socket)
	for {
		op, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		status := ipc.IpcErrorInvalid
		if op == "get=1\n" {
			if end, err := reader.ReadString('\n'); err != nil || end != "\n" {
				return
			}
			status = 0
			writer := bufio.NewWriter(socket)
			if device.wg.IpcGetOperation(writer) != nil {
				status = ipc.IpcErrorIO
			}
			if writer.Flush() != nil {
				return
			}
		}
		fmt.Fprintf(socket, "errno=%d\n\n", status)
		if status != 0 {
			return
		}
	}
}
