/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2021 Kusakabe Si. All Rights Reserved.
 */

package device

import (
	"fmt"
	"time"

	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
)

// routineResetEndpoints resolves the endpoints of dead static peers again.
func (device *Device) routineResetEndpoints(interval time.Duration) {
	if interval < 10*time.Millisecond {
		return
	}
	for !device.isClosed.Load() {
		for _, peer := range device.allPeers() {
			peer.resetEndpoints()
		}
		time.Sleep(interval)
	}
}

func (device *Device) routineClearL2FIB() {
	if device.EdgeConfig.L2FIBTimeout <= 0.01 {
		return
	}
	timeout := mtypes.S2TD(device.EdgeConfig.L2FIBTimeout)
	for !device.isClosed.Load() {
		device.l2fib.Range(func(k any, v any) bool {
			val := v.(IdAndTime)
			if time.Now().After(val.Time.Add(timeout)) {
				mac := k.(tap.MacAddress)
				device.l2fib.Delete(k)
				if device.LogLevel.LogInternal {
					fmt.Printf("Internal: L2FIB [%v -> %v] deleted.\n", mac.String(), val.ID)
				}
			}
			return true
		})
		time.Sleep(timeout)
	}
}
