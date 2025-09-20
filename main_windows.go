/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"fmt"
	"os"
	"os/signal"

	"golang.org/x/sys/windows"

	"golang.zx2c4.com/wireguard/conf"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(ExitSetupFailed)
	}
	configPath := os.Args[1]

	config, err := conf.LoadFromPath(configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to load config: %v", err)
		os.Exit(ExitSetupFailed)
	}

	interfaceName := "wg0"
	fmt.Fprintln(os.Stderr, "Warning: this is a test program for Windows, mainly used for debugging this Go package. For a real WireGuard for Windows client, the repo you want is <https://git.zx2c4.com/wireguard-windows/>, which includes this code as a module.")

	logger := device.NewLogger(
		device.LogLevelVerbose,
		fmt.Sprintf("(%s) ", interfaceName),
	)
	logger.Verbosef("Starting wireguard-go version %s", Version)

	tun, err := tun.CreateTUN(interfaceName, 0)
	if err != nil {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}

	device := device.NewDevice(tun, conn.NewDefaultBind(), logger)
	err = device.SetConfig(config)
	if err != nil {
		logger.Errorf("Failed to set device configuration: %v", err)
		os.Exit(ExitSetupFailed)
	}
	err = device.Up()
	if err != nil {
		logger.Errorf("Failed to bring up device: %v", err)
		os.Exit(ExitSetupFailed)
	}
	logger.Verbosef("Device started")

	term := make(chan os.Signal, 1)
	// wait for program to terminate

	signal.Notify(term, os.Interrupt)
	signal.Notify(term, windows.SIGTERM)

	select {
	case <-term:
	case <-device.Wait():
	}

	// clean up
	device.Close()

	logger.Verbosef("Shutting down")
}
