// Package mactun carries IPv4 packets and route configuration between the
// unprivileged Hub stack and the small macOS privileged utun helper.
package mactun

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	FrameReady     byte = 1 // helper -> hub: JSON ReadyInfo
	FrameError     byte = 2 // helper -> hub: UTF-8 fatal message
	FramePacket    byte = 3 // both: raw IPv4 packet
	FrameConfig    byte = 4 // hub -> helper: JSON Config (initial and route updates)
	FrameConfigAck byte = 5 // helper -> hub: JSON ConfigAck (route update result)
	FrameStop      byte = 6 // hub -> helper: graceful stop request
)

const (
	MaxPacketSize = 64 * 1024
	MaxFrameSize  = 4 << 20
)

type Config struct {
	LocalIP  string   `json:"localIp"`
	MTU      int      `json:"mtu"`
	Prefixes []string `json:"prefixes"`
}

type ReadyInfo struct {
	IfName string `json:"ifName"`
}

type ConfigAck struct {
	Error string `json:"error,omitempty"`
}

func EncodeConfig(c Config) ([]byte, error) {
	if len(c.Prefixes) == 0 {
		return nil, errors.New("macOS 接管至少需要一个 IPv4 网段")
	}
	return json.Marshal(c)
}

func DecodeConfig(b []byte) (Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, err
	}
	if c.MTU <= 0 || c.MTU > 9000 {
		return Config{}, fmt.Errorf("非法 MTU %d", c.MTU)
	}
	if len(c.Prefixes) == 0 {
		return Config{}, errors.New("配置缺少 IPv4 网段")
	}
	return c, nil
}

func WriteFrame(w io.Writer, kind byte, payload []byte) error {
	if len(payload) > MaxFrameSize {
		return errors.New("帧超过大小上限")
	}
	header := [5]byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func ReadFrame(r io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length > MaxFrameSize {
		return 0, nil, fmt.Errorf("帧长度异常：%d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return header[0], payload, nil
}
