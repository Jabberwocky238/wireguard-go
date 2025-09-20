//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conf"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	ExitSetupSuccess = 0
	ExitSetupFailed  = 1
)

const (
	ENV_WG_TUN_FD             = "WG_TUN_FD"
	ENV_WG_UAPI_FD            = "WG_UAPI_FD"
	ENV_WG_PROCESS_FOREGROUND = "WG_PROCESS_FOREGROUND"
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
	// get log level (default: info)

	logLevel := func() int {
		switch os.Getenv("LOG_LEVEL") {
		case "verbose", "debug":
			return device.LogLevelVerbose
		case "error":
			return device.LogLevelError
		case "silent":
			return device.LogLevelSilent
		}
		return device.LogLevelError
	}()

	// open TUN device (or use supplied fd)

	tdev, err := func() (tun.Device, error) {
		tunFdStr := os.Getenv(ENV_WG_TUN_FD)
		if tunFdStr == "" {
			return tun.CreateTUN(interfaceName, device.DefaultMTU)
		}

		// construct tun device from supplied fd

		fd, err := strconv.ParseUint(tunFdStr, 10, 32)
		if err != nil {
			return nil, err
		}

		err = unix.SetNonblock(int(fd), true)
		if err != nil {
			return nil, err
		}

		file := os.NewFile(uintptr(fd), "")
		return tun.CreateTUNFromFile(file, device.DefaultMTU)
	}()

	if err == nil {
		realInterfaceName, err2 := tdev.Name()
		if err2 == nil {
			interfaceName = realInterfaceName
		}
	}

	logger := device.NewLogger(
		logLevel,
		fmt.Sprintf("(%s) ", interfaceName),
	)

	logger.Verbosef("Starting wireguard-go version %s", Version)

	if err != nil {
		logger.Errorf("Failed to create TUN device: %v", err)
		os.Exit(ExitSetupFailed)
	}
	device := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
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
	// // open UAPI file (or use supplied fd)

	// fileUAPI, err := func() (*os.File, error) {
	// 	uapiFdStr := os.Getenv(ENV_WG_UAPI_FD)
	// 	if uapiFdStr == "" {
	// 		return ipc.UAPIOpen(interfaceName)
	// 	}

	// 	// use supplied fd

	// 	fd, err := strconv.ParseUint(uapiFdStr, 10, 32)
	// 	if err != nil {
	// 		return nil, err
	// 	}

	// 	return os.NewFile(uintptr(fd), ""), nil
	// }()
	// if err != nil {
	// 	logger.Errorf("UAPI listen error: %v", err)
	// 	os.Exit(ExitSetupFailed)
	// 	return
	// }

	logger.Verbosef("Device started")

	term := make(chan os.Signal, 1)

	// wait for program to terminate

	signal.Notify(term, unix.SIGTERM)
	signal.Notify(term, os.Interrupt)

	select {
	case <-term:
	case <-device.Wait():
	}

	// clean up
	device.Close()

	logger.Verbosef("Shutting down")
}
