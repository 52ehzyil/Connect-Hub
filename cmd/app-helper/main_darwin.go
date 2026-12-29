//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/ehzyil/connect-hub/internal/mactun"
)

// desktopLicenseBuild is referenced by buildtool ldflags; self-use public macOS
// builds leave it empty and the utun helper only manages utun + resource routes.
var desktopLicenseBuild string

const macHelperProtocolVersion = 1

func runMacTunHelper() error {
	stdin, stdout := os.Stdin, os.Stdout
	if os.Geteuid() != 0 {
		return errors.New("macOS 网络接管助手需要 root 权限")
	}

	// Initial config must arrive promptly; don't leave a root utun idle forever.
	type firstFrame struct {
		b []byte
		k byte
		e error
	}
	ch := make(chan firstFrame, 1)
	go func() {
		k, b, err := mactun.ReadFrame(stdin)
		ch <- firstFrame{b: b, k: k, e: err}
	}()
	var cfg mactun.Config
	select {
	case <-time.After(15 * time.Second):
		return errors.New("等待初始接管配置超时")
	case r := <-ch:
		if r.e != nil || r.k != mactun.FrameConfig {
			return fmt.Errorf("读取初始配置失败：%v", r.e)
		}
		c, err := mactun.DecodeConfig(r.b)
		if err != nil {
			return err
		}
		cfg = c
	}

	sendMu := sync.Mutex{}
	send := func(kind byte, payload []byte) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return mactun.WriteFrame(stdout, kind, payload)
	}
	failBeforeReady := func(err error) error {
		_ = send(mactun.FrameError, []byte(err.Error()))
		return err
	}

	dev, err := mactun.OpenUTUN()
	if err != nil {
		return failBeforeReady(err)
	}
	if err := mactun.ConfigureInterface(dev.IfName(), cfg.LocalIP, cfg.MTU); err != nil {
		dev.Close()
		return failBeforeReady(err)
	}
	current, err := mactun.SyncRoutes(dev.IfName(), nil, cfg.Prefixes)
	if err != nil {
		dev.Close()
		return failBeforeReady(err)
	}

	ready, _ := json.Marshal(mactun.ReadyInfo{IfName: dev.IfName()})
	if err := send(mactun.FrameReady, ready); err != nil {
		_ = mactun.RemoveRoutes(dev.IfName(), current)
		dev.Close()
		return err
	}

	var closeOnce sync.Once
	cleanup := func() {
		closeOnce.Do(func() {
			_ = mactun.RemoveRoutes(dev.IfName(), current)
			_ = dev.Close()
		})
	}
	defer cleanup()

	// utun -> hub packets
	go func() {
		defer func() {
			// Trigger cleanup by closing stdin pipe when utun read fails.
			_ = stdin.Close()
		}()
		for {
			pkt, err := dev.ReadPacket()
			if err != nil {
				return
			}
			if len(pkt) == 0 {
				continue
			}
			if err := send(mactun.FramePacket, pkt); err != nil {
				return
			}
		}
	}()

	// Clean up on SIGTERM/SIGINT (e.g. normal launchd/shell stop).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = stdin.Close()
	}()

	for {
		kind, payload, err := mactun.ReadFrame(stdin)
		if err != nil {
			return nil // stdin EOF means parent exited; cleanup runs via defer
		}
		switch kind {
		case mactun.FramePacket:
			if err := dev.WritePacket(payload); err != nil {
				return err
			}
		case mactun.FrameConfig:
			next, err := mactun.DecodeConfig(payload)
			if err != nil {
				ack, _ := json.Marshal(mactun.ConfigAck{Error: err.Error()})
				_ = send(mactun.FrameConfigAck, ack)
				continue
			}
			nextPrefixes, syncErr := mactun.SyncRoutes(dev.IfName(), current, next.Prefixes)
			current = nextPrefixes
			ackMsg := mactun.ConfigAck{}
			if syncErr != nil {
				ackMsg.Error = syncErr.Error()
			}
			ack, _ := json.Marshal(ackMsg)
			if err := send(mactun.FrameConfigAck, ack); err != nil {
				return nil
			}
		case mactun.FrameStop:
			return nil
		}
	}
}

func main() {
	protoVersion := flag.Bool("protocol-version", false, "print helper protocol version")
	serveMacTun := flag.Bool("serve-mac-tun", false, "run macOS resource TUN helper")
	authReq := flag.Bool("authorization-required", false, "report embedded licence trust")
	flag.Parse()
	if *authReq {
		if desktopLicenseBuild != "" {
			fmt.Println("yes")
		} else {
			fmt.Println("no")
		}
		return
	}
	if *protoVersion {
		fmt.Println(macHelperProtocolVersion)
		return
	}
	if *serveMacTun {
		if err := runMacTunHelper(); err != nil {
			fmt.Fprintln(os.Stderr, "macOS capture helper:", err)
			os.Exit(1)
		}
		return
	}
	fmt.Fprintln(os.Stderr, "usage: connect-hub-capture --serve-mac-tun")
	os.Exit(2)
}
