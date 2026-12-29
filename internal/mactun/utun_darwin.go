//go:build darwin

package mactun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

const (
	darwinAFSYSTEM     = 32 // AF_SYSTEM on macOS
	darwinSyspctl      = 2  // SYSPROTO_CONTROL
	darwinCTLIOCGINFO  = 0xC0644E03
	darwinAFControl    = 2 // AF_SYS_CONTROL
	darwinUtunOptIfnme = 2 // UTUN_OPT_IFNAME
	darwinAFInet       = 2
)

// Device wraps a macOS utun control socket. Read/Write exchange complete IPv4
// packets; macOS prepends/strips a 4-byte big-endian address-family header.
type Device struct {
	fd   int
	mu   sync.Mutex
	name string
}

func OpenUTUN() (*Device, error) {
	fd, err := syscall.Socket(darwinAFSYSTEM, syscall.SOCK_DGRAM, darwinSyspctl)
	if err != nil {
		return nil, fmt.Errorf("创建 utun socket：%w", err)
	}
	// struct ctl_info { u_int ctl_id; char ctl_name[96]; }
	var info [100]byte
	copy(info[4:], []byte("com.apple.net.utun_control"))
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), darwinCTLIOCGINFO, uintptr(unsafe.Pointer(&info[0])))
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("ioctl CTLIOCGINFO：%w", errno)
	}
	ctlID := binary.LittleEndian.Uint32(info[:4])
	// macOS struct sockaddr_ctl is 32 bytes (with 5 reserved uint32 slots)
	var addr [32]byte
	addr[0] = 32 // sc_len
	addr[1] = darwinAFSYSTEM
	binary.LittleEndian.PutUint16(addr[2:4], darwinAFControl)
	binary.LittleEndian.PutUint32(addr[4:8], ctlID)
	// sc_unit stays 0: kernel picks the next available utun index.
	_, _, errno = syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&addr[0])), uintptr(len(addr)))
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("connect utun：%w", errno)
	}

	var nameBuf [64]byte
	optLen := uint32(len(nameBuf))
	_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), darwinSyspctl, darwinUtunOptIfnme,
		uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&optLen)), 0)
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("读取 utun 接口名：%w", errno)
	}
	n := int(optLen)
	if n <= 0 || n > len(nameBuf) {
		n = len(nameBuf)
	}
	name := string(nameBuf[:n])
	for len(name) > 0 && name[len(name)-1] == 0 {
		name = name[:len(name)-1]
	}
	if name == "" {
		syscall.Close(fd)
		return nil, errors.New("utun 接口名为空")
	}
	return &Device{fd: fd, name: name}, nil
}

func (d *Device) IfName() string { return d.name }

func (d *Device) ReadPacket() ([]byte, error) {
	buf := make([]byte, MaxPacketSize+4)
	n, err := syscall.Read(d.fd, buf)
	if err != nil {
		return nil, err
	}
	if n < 4 {
		return nil, nil
	}
	family := binary.BigEndian.Uint32(buf[:4])
	if family != darwinAFInet {
		return nil, nil // ignore non-IPv4 frames
	}
	return append([]byte(nil), buf[4:n]...), nil
}

func (d *Device) WritePacket(pkt []byte) error {
	if len(pkt) < 20 || len(pkt) > MaxPacketSize {
		return errors.New("非法 IPv4 包长度")
	}
	out := make([]byte, 4+len(pkt))
	binary.BigEndian.PutUint32(out[:4], darwinAFInet)
	copy(out[4:], pkt)
	d.mu.Lock()
	defer d.mu.Unlock()
	n, err := syscall.Write(d.fd, out)
	if err == nil && n != len(out) {
		return ioShortWrite{}
	}
	return err
}

type ioShortWrite struct{}

func (ioShortWrite) Error() string { return "utun short write" }

func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fd < 0 {
		return nil
	}
	err := syscall.Close(d.fd)
	d.fd = -1
	return err
}
