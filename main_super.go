/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2021 Kusakabe Si. All Rights Reserved.
 */

package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/google/shlex"

	"github.com/KusakabeSi/EtherGuard-VPN/device"
	"github.com/KusakabeSi/EtherGuard-VPN/gencfg"
	"github.com/KusakabeSi/EtherGuard-VPN/mtypes"
	"github.com/KusakabeSi/EtherGuard-VPN/supernode"
	yaml "gopkg.in/yaml.v2"
)

func printExampleSuperConf() {
	sconfig, _ := gencfg.GetExampleSuperConf("", true)
	scprint, _ := yaml.Marshal(sconfig)
	fmt.Print(string(scprint))
}

func newLogger(level string, name string) *device.Logger {
	logLevel := device.LogLevelError
	switch level {
	case "verbose", "debug":
		logLevel = device.LogLevelVerbose
	case "silent":
		logLevel = device.LogLevelSilent
	}
	return device.NewLogger(logLevel, fmt.Sprintf("(%s) ", name))
}

// runPostScript runs a command with additional environment variables.
func runPostScript(script string, envs map[string]string, log bool) error {
	if script == "" {
		return nil
	}
	cmdarg, err := shlex.Split(script)
	if err != nil {
		return fmt.Errorf("error parse PostScript %v", err)
	}
	if len(cmdarg) == 0 {
		return nil
	}
	if log {
		fmt.Printf("PostScript: exec.Command(%v)\n", cmdarg)
	}
	cmd := exec.Command(cmdarg[0], cmdarg[1:]...)
	cmd.Env = os.Environ()
	for k, v := range envs {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("exec.Command(%v) failed with %v", cmdarg, err)
	}
	if log {
		fmt.Printf("PostScript output: %s\n", string(out))
	}
	return nil
}

func Super(configPath string, useUAPI bool, printExample bool) (err error) {
	if printExample {
		printExampleSuperConf()
		return nil
	}
	var sconfig mtypes.SuperConfig
	err = mtypes.ReadYaml(configPath, &sconfig)
	if err != nil {
		fmt.Printf("Error read config: %v\t%v\n", configPath, err)
		return err
	}
	NodeName := sconfig.NodeName
	if len(NodeName) > 32 {
		return errors.New("Node name can't longer than 32 :" + NodeName)
	}
	logger := newLogger(sconfig.LogLevel.LogLevel, NodeName)
	template, _ := gencfg.GetExampleEdgeConf(sconfig.EdgeTemplate, true)
	server, err := supernode.New(&sconfig, configPath, template, logger, Version)
	if err != nil {
		return err
	}
	defer server.Close()

	errs := make(chan error, 1<<3)
	if useUAPI {
		uapi, err := startUAPI(NodeName, logger, server.Device(), errs)
		if err != nil {
			return err
		}
		defer uapi.Close()
	}
	if listen := sconfig.ListenPort_ManageAPI; listen != "" {
		if !strings.Contains(listen, ":") {
			listen = ":" + listen
		}
		go func() { errs <- http.ListenAndServe(listen, server.ManageHandler()) }()
	}
	err = runPostScript(sconfig.PostScript, map[string]string{"EG_MODE": "super", "EG_NODE_NAME": NodeName}, sconfig.LogLevel.LogInternal)
	if err != nil {
		return err
	}
	server.Start()

	SdNotify, err := mtypes.SdNotify(false, mtypes.SdNotifyReady)
	if sconfig.LogLevel.LogInternal {
		fmt.Printf("Internal: SdNotify:%v err:%v\n", SdNotify, err)
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, os.Interrupt)
	select {
	case <-term:
	case err := <-errs:
		return err
	case code := <-server.Device().Wait():
		if code != 0 {
			return syscall.Errno(code)
		}
	}
	logger.Verbosef("Shutting down")
	return nil
}
