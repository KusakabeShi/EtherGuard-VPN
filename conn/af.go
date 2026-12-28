/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 Kusakabe Si. All Rights Reserved.
 */

package conn

import (
	"fmt"
	"net"
)

type EnabledAf struct {
	IPv4       bool   `yaml:"IPv4"`
	IPv6       bool   `yaml:"IPv6"`
	ListenIPv4 string `yaml:"ListenIPv4"`
	ListenIPv6 string `yaml:"ListenIPv6"`
}

func (self EnabledAf) Disalbed2Enabled() EnabledAf {
	return EnabledAf{
		!self.IPv4,
		!self.IPv6,
		self.ListenIPv4,
		self.ListenIPv6,
	}
}

func (self EnabledAf) GetOnly4() EnabledAf {
	return EnabledAf{
		self.IPv4,
		false,
		self.ListenIPv4,
		"",
	}
}

func (self EnabledAf) GetOnly6() EnabledAf {
	return EnabledAf{
		false,
		self.IPv6,
		"",
		self.ListenIPv6,
	}
}

var EnabledAf4 = EnabledAf{
	IPv4: true,
	IPv6: false,
}
var EnabledAf6 = EnabledAf{
	IPv4: false,
	IPv6: true,
}
var EnabledAf46 = EnabledAf{
	IPv4: true,
	IPv6: true,
}

func LookupIP(host_port string, Af EnabledAf, AfPrefer int) (string, string, error) {
	if host_port == "" {
		return "", "", fmt.Errorf("error lookup ip from empty string")
	}
	var conn net.Conn
	var err error
	var af_try_order []string

	var NetStr string
	if Af.IPv4 && Af.IPv6 {
		switch AfPrefer {
		case 0:
			af_try_order = []string{"udp"}
		case 4:
			af_try_order = []string{"udp4", "udp6", "udp"}
		case 6:
			af_try_order = []string{"udp6", "udp4", "udp"}
		default:
			return "", "", fmt.Errorf("unknown address family:%v", AfPrefer)
		}
	} else if Af.IPv4 {
		af_try_order = []string{"udp4"}
	} else if Af.IPv6 {
		af_try_order = []string{"udp6"}
	} else {
		return "", "", fmt.Errorf("no EnabledAf:%v", Af)
	}
	for _, af := range af_try_order {
		conn, err = net.Dial(af, host_port)
		if err == nil {
			NetStr = af
			break
		}
	}

	if err != nil {
		return "", "", err
	}
	defer conn.Close()
	return NetStr, conn.RemoteAddr().String(), nil
}

func ValidIP(ip net.IP) bool {
	for b := range ip {
		if b != 0 {
			return true
		}
	}
	return false
}
