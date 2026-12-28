/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2021 Kusakabe Si. All Rights Reserved.
 */

package gencfg

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/KusakabeSi/EtherGuard-VPN/conn"
	"github.com/KusakabeSi/EtherGuard-VPN/device"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/tap"
	yaml "gopkg.in/yaml.v2"
)

func ParseIDs(s string) ([]int, int, int, error) {
	ret := make([]int, 0)
	if len(s) <= 3 {
		return ret, 0, 0, fmt.Errorf("Parse Error: %v", s)
	}
	if s[0] != '[' {
		return ret, 0, 0, fmt.Errorf("Parse Error: %v", s)
	}
	if s[len(s)-1] != ']' {
		return ret, 0, 0, fmt.Errorf("Parse Error: %v", s)
	}
	s = s[1 : len(s)-1]
	as := strings.Split(s, ",")
	min := math.MaxUint16
	max := 0
	for i, es := range as {
		if strings.Contains(es, "~") {
			esl := strings.SplitN(es, "~", 2)
			si, err := strconv.ParseInt(esl[0], 10, 16)
			if err != nil {
				return ret, min, max, err
			}
			ei, err := strconv.ParseInt(esl[1], 10, 16)
			if err != nil {
				return ret, min, max, err
			}
			if si >= ei {
				return ret, min, max, fmt.Errorf("end %v must > start %v", ei, si)
			}
			if int(si) < 0 {
				return ret, min, max, fmt.Errorf("node ID < 0 at element %v", i)
			}
			if min > int(si) {
				min = int(si)
			}
			if int(si) < max {
				return ret, min, max, fmt.Errorf("list out of order at the %vth element: %v", i, es)
			} else if int(si) == max {
				return ret, min, max, fmt.Errorf("duplicate id in the %vth element: %v", i, es)
			}
			max = int(ei)
			for ; si <= ei; si++ {
				ret = append(ret, int(si))
			}
		} else {
			si, err := strconv.ParseInt(es, 10, 16)
			if err != nil {
				return ret, min, max, err
			}
			if int(si) < max {
				return ret, min, max, fmt.Errorf("List out of order at the %vth element!", i)
			} else if int(si) == max {
				return ret, min, max, fmt.Errorf("duplicate id in the %vth element", i)
			}
			if min > int(si) {
				min = int(si)
			}
			max = int(si)
			ret = append(ret, int(si))
		}
	}
	return ret, min, max, nil
}

func printExampleSMCfg() {
	tconfig := SMCfg{}
	toprint, _ := yaml.Marshal(tconfig)
	fmt.Print(string(toprint))
}

func GenSuperCfg(SMCinfigPath string, printExample bool) (err error) {
	SMCfg := SMCfg{}
	if printExample {
		printExampleSMCfg()
		return
	}
	err = mtypes.ReadYaml(SMCinfigPath, &SMCfg)
	if err != nil {
		return err
	}

	os.Chdir(filepath.Dir(SMCinfigPath))

	err = os.MkdirAll(SMCfg.ConfigOutputDir, 0o700)
	if err != nil {
		return err
	}
	var fileWriter bulkFileWriter
	fileWriter.files = make(map[string]fileWriterfile)
	fileWriter.ow = SMCfg.ConfigOutputDirOW

	if SMCfg.SuperConfigTemplate != "" {
		var sconfig mtypes.SuperConfig
		err = mtypes.ReadYaml(SMCfg.SuperConfigTemplate, &sconfig)
		if err != nil {
			fmt.Printf("Error read config: %v\t%v\n", SMCfg.SuperConfigTemplate, err)
			return err
		}
	}

	if SMCfg.EdgeConfigTemplate != "" {
		var econfig mtypes.EdgeConfig
		err = mtypes.ReadYaml(SMCfg.EdgeConfigTemplate, &econfig)
		if err != nil {
			fmt.Printf("Error read config: %v\t%v\n", SMCfg.EdgeConfigTemplate, err)
			return err
		}
	}

	if len(SMCfg.NetworkName) > 10 {
		return fmt.Errorf("Name too long")
	}
	allowed := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-"
	for _, c := range []byte(SMCfg.NetworkName) {
		if strings.Contains(allowed, string(c)) == false {
			return fmt.Errorf("Name can only contain %v", allowed)
		}
	}

	supers := append([]SMSuper{SMCfg.Supernode}, SMCfg.MoreSupernodes...)
	sconfigs := make([]mtypes.SuperConfig, len(supers))
	infos := make([]mtypes.SupernodeInfo, len(supers))
	for i, super := range supers {
		if infos[i], err = super.info(); err != nil {
			return fmt.Errorf("super node %d: %w", i+1, err)
		}
		sconfig, _ := GetExampleSuperConf(SMCfg.SuperConfigTemplate, false)
		priv, pub := device.RandomKeyPair()
		infos[i].PubKey = pub.ToString()
		sconfig.PrivKey = priv.ToString()
		sconfig.NodeName = SMCfg.NetworkName + "SN" + superSuffix(i)
		sconfig.API_Prefix = super.API_Prefix
		sconfig.ListenPort = super.ListenPort
		sconfig.ListenPort_ManageAPI = strconv.Itoa(super.ListenPort)
		sconfig.EdgeTemplate = SMCfg.EdgeConfigTemplate
		sconfig.Peers = nil
		sconfigs[i] = sconfig
	}
	if len(supers) > 1 { // all have to give the same keys to the edges
		secret := device.RandomPSK().ToString()
		for i := range sconfigs {
			sconfigs[i].PSKSecret = secret
		}
	}

	NodeIDs, _, ModeIDmax, err := ParseIDs(SMCfg.EdgeNode.NodeIDs)
	if err != nil {
		return
	}
	MacPrefix := SMCfg.EdgeNode.MacPrefix

	if MacPrefix != "" {
		_, err = tap.GetMacAddr(MacPrefix, uint32(ModeIDmax))
		if err != nil {
			return err
		}
	} else {
		pbyte := mtypes.RandomBytes(4, []byte{0xaa, 0xbb, 0xcc, 0xdd})
		pbyte[0] &^= 0b00000001
		pbyte[0] |= 0b00000010
		MacPrefix = fmt.Sprintf("%02X:%02X:%02X:%02X", pbyte[0], pbyte[1], pbyte[2], pbyte[3])
	}

	IPv4Block := SMCfg.EdgeNode.IPv4Range
	if IPv4Block != "" {
		_, _, err = tap.GetIP(4, IPv4Block, uint32(ModeIDmax))
		if err != nil {
			return err
		}
	}

	IPv6Block := SMCfg.EdgeNode.IPv6Range
	if IPv6Block != "" {
		_, _, err = tap.GetIP(6, IPv6Block, uint32(ModeIDmax))
		if err != nil {
			return err
		}
	}

	IPv6LLBlock := SMCfg.EdgeNode.IPv6LLRange
	if IPv6LLBlock != "" {
		_, _, err = tap.GetIP(6, IPv6LLBlock, uint32(ModeIDmax))
		if err != nil {
			return err
		}
	}

	econfig, _ := GetExampleEdgeConf(SMCfg.EdgeConfigTemplate, false)
	for _, ii := range NodeIDs {
		i := mtypes.Vertex(ii)
		PrivKeyE, PubKeyE := device.RandomKeyPair()
		idstr := fmt.Sprintf("%0"+strconv.Itoa(len(strconv.Itoa(ModeIDmax)))+"d", i)

		econfig.NodeName = SMCfg.NetworkName
		econfig.Interface.Name = SMCfg.NetworkName
		if SMCfg.NetworkIFNameID {
			econfig.NodeName += idstr
			econfig.Interface.Name += idstr
		}
		econfig.Interface.MacAddrPrefix = MacPrefix
		econfig.Interface.IPv4CIDR = IPv4Block
		econfig.Interface.IPv6CIDR = IPv6Block
		econfig.Interface.IPv6LLPrefix = IPv6LLBlock

		econfig.NodeID = i
		econfig.PrivKey = PrivKeyE.ToString()
		econfig.DynamicRoute.SuperNode.UseSuperNode = true
		econfig.DynamicRoute.SuperNode.Supernodes = nil
		for n, info := range infos {
			info.PSKey = device.RandomPSK().ToString()
			econfig.DynamicRoute.SuperNode.Supernodes = append(econfig.DynamicRoute.SuperNode.Supernodes, info)
			sconfigs[n].Peers = append(sconfigs[n].Peers, mtypes.SuperPeerInfo{
				NodeID:         i,
				Name:           SMCfg.NetworkName + idstr,
				PubKey:         PubKeyE.ToString(),
				PSKey:          info.PSKey,
				AdditionalCost: econfig.DynamicRoute.AdditionalCost,
				SkipLocalIP:    econfig.DynamicRoute.SuperNode.SkipLocalIP,
			})
		}
		mtypesBytes, _ := yaml.Marshal(econfig)
		fileWriter.WriteFile(filepath.Join(SMCfg.ConfigOutputDir, SMCfg.NetworkName+"_edge"+idstr+".yaml"), mtypesBytes, 0o600)
	}
	for i, sconfig := range sconfigs {
		mtypesBytes, _ := yaml.Marshal(sconfig)
		fileWriter.WriteFile(filepath.Join(SMCfg.ConfigOutputDir, SMCfg.NetworkName+"_super"+superSuffix(i)+".yaml"), mtypesBytes, 0o600)
	}
	return fileWriter.Commit()
}

// superSuffix returns the number of a supernode, except for the first one.
func superSuffix(i int) string {
	if i == 0 {
		return ""
	}
	return strconv.Itoa(i + 1)
}

// info checks the endpoints and returns them in the format of the config.
func (s *SMSuper) info() (info mtypes.SupernodeInfo, err error) {
	port := strconv.Itoa(s.ListenPort)
	if s.EndpointV4 == "" && s.EndpointV6 == "" {
		return info, fmt.Errorf("must provide at least one of the IPv4 and IPv6 endpoints")
	}
	if s.EndpointV4 != "" {
		if _, _, err = conn.LookupIP(s.EndpointV4+":"+port, conn.EnabledAf4, 0); err != nil {
			return
		}
	}
	if s.EndpointV6 != "" {
		if strings.Contains(s.EndpointV6, ":") && (s.EndpointV6[0] != '[' || s.EndpointV6[len(s.EndpointV6)-1] != ']') {
			return info, fmt.Errorf("Invalid IPv6 format, please use [%v] instead", s.EndpointV6)
		}
		if _, _, err = conn.LookupIP(s.EndpointV6+":"+port, conn.EnabledAf6, 0); err != nil {
			return
		}
	}
	if s.EndpointV4 == s.EndpointV6 { // a domain name with both
		info.EndPoint = s.EndpointV4 + ":" + port
		return
	}
	if s.EndpointV4 != "" {
		info.Endpoints.Set(conn.NewUplinkID(false, 1), s.EndpointV4+":"+port)
	}
	if s.EndpointV6 != "" {
		info.Endpoints.Set(conn.NewUplinkID(true, 1), s.EndpointV6+":"+port)
	}
	return
}
