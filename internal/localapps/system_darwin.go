//go:build darwin

package localapps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ehzyil/connect-hub/internal/mactun"
	"github.com/ehzyil/connect-hub/internal/netpolicy"
	"github.com/ehzyil/connect-hub/internal/packetstack"
	"github.com/ehzyil/connect-hub/internal/proxy"
	"github.com/ehzyil/connect-hub/internal/vpn"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const macTunProtocolVersion = 1

func macCaptureHelperPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("CONNECT_HUB_MAC_CAPTURE")); custom != "" {
		return custom, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	return filepath.Join(filepath.Dir(exe), "core", "connect-hub-capture"), nil
}

func runWithTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func probeMacHelperPrivilege(helperPath string) error {
	out, err := runWithTimeout(8*time.Second, "sudo", "-n", helperPath, "--protocol-version")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != fmt.Sprint(macTunProtocolVersion) {
		return fmt.Errorf("助手协议版本不符：%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ensureMacTunPrivilege installs a scoped NOPASSWD sudoers rule for only this
// helper binary so sudo -n can pipe packets from the Hub process.
func ensureMacTunPrivilege(helperPath string) error {
	if err := probeMacHelperPrivilege(helperPath); err == nil {
		return nil
	}
	username := os.Getenv("USER")
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}
	if username == "" {
		return errors.New("无法确定当前 macOS 用户名以配置接管助手授权")
	}
	escapedHelper := strings.ReplaceAll(helperPath, " ", `\ `)
	rule := username + " ALL=(root) NOPASSWD: " + escapedHelper
	singleQuoted := "'" + strings.ReplaceAll(rule, "'", `'\''`) + "'"
	const sudoersFile = "/etc/sudoers.d/connect-hub-mactun"
	shellCmd := "printf '%s\\n' " + singleQuoted + " > " + sudoersFile + " && chmod 440 " + sudoersFile + " && chown root:wheel " + sudoersFile
	appleEscaped := strings.ReplaceAll(strings.ReplaceAll(shellCmd, `\`, `\\`), `"`, `\"`)
	script := fmt.Sprintf(`do shell script "%s" with administrator privileges`, appleEscaped)
	if out, err := runWithTimeout(120*time.Second, "osascript", "-e", script); err != nil {
		return fmt.Errorf("macOS 接管助手提权被取消或失败：%v（%s）", err, strings.TrimSpace(string(out)))
	}
	if err := probeMacHelperPrivilege(helperPath); err != nil {
		return fmt.Errorf("提权规则写入后仍无法启动接管助手：%w", err)
	}
	return nil
}

type macSystemCapture struct {
	life    context.Context
	cancel  context.CancelFunc
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	logFile *os.File

	stack   *packetstack.Stack
	dial    DialFunc
	ackCh   chan mactun.ConfigAck
	writeMu sync.Mutex
	opMu    sync.Mutex

	mu        sync.Mutex
	err       error
	known     []netpolicy.Range
	prefixKey string
	closed    bool

	done      chan struct{}
	doneOnce  sync.Once
	closeOnce sync.Once
	slots     chan struct{}
}

func (r *macSystemCapture) readInitialFrame(timeout time.Duration) (byte, []byte, error) {
	type res struct {
		k byte
		b []byte
		e error
	}
	ch := make(chan res, 1)
	go func() {
		k, b, e := mactun.ReadFrame(r.stdout)
		ch <- res{k, b, e}
	}()
	select {
	case out := <-ch:
		return out.k, out.b, out.e
	case <-time.After(timeout):
		_ = r.stdout.Close()
		_ = r.cmd.Process.Kill()
		_ = <-ch
		return 0, nil, errors.New("等待 macOS 接管助手就绪超时")
	}
}

// StartSystemCapture starts the macOS resource TUN helper and runs the shared
// packetstack inside the unprivileged Hub process.
func (m *Manager) StartSystemCapture(ctx context.Context, configs []CaptureConfig, dial DialFunc) (SystemCapture, error) {
	if dial == nil {
		return nil, errors.New("缺少系统 TUN 拨号入口")
	}
	prefixes, known, key, err := macRoutePrefixes(configs)
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, errors.New("当前网关没有可接管的 IPv4 网段资源")
	}
	helperPath, err := macCaptureHelperPath()
	if err != nil {
		return nil, err
	}
	if err := ensureMacTunPrivilege(helperPath); err != nil {
		return nil, err
	}

	life, cancel := context.WithCancel(context.Background())
	r := &macSystemCapture{
		life: life, cancel: cancel, dial: dial, ackCh: make(chan mactun.ConfigAck, 16),
		done: make(chan struct{}), slots: make(chan struct{}, 512),
		known: known, prefixKey: key,
	}
	r.logFile, err = os.OpenFile(filepath.Join(os.TempDir(), "connect-hub-mactun.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		cancel()
		return nil, err
	}
	r.cmd = exec.Command("sudo", "-n", helperPath, "--serve-mac-tun")
	r.cmd.Stderr = r.logFile
	r.stdin, err = r.cmd.StdinPipe()
	if err != nil {
		r.cleanupFailed()
		return nil, err
	}
	r.stdout, err = r.cmd.StdoutPipe()
	if err != nil {
		r.cleanupFailed()
		return nil, err
	}
	if err := r.cmd.Start(); err != nil {
		r.cleanupFailed()
		return nil, fmt.Errorf("启动 macOS 接管助手：%w", err)
	}
	go r.waitProcess(ctx)

	cfgPayload, err := mactun.EncodeConfig(mactun.Config{LocalIP: "10.255.255.1", MTU: packetstack.MTU, Prefixes: prefixes})
	if err != nil {
		r.Close()
		return r, err
	}
	if err := r.writeFrame(mactun.FrameConfig, cfgPayload); err != nil {
		r.Close()
		return r, err
	}
	kind, body, err := r.readInitialFrame(15 * time.Second)
	if err != nil || kind != mactun.FrameReady {
		r.Close()
		if kind == mactun.FrameError {
			return r, errors.New(string(body))
		}
		if err == nil {
			err = fmt.Errorf("助手返回未知启动帧 %d", kind)
		}
		return r, fmt.Errorf("macOS 接管助手启动失败：%w", err)
	}

	dev := &macPipeDevice{r: r}
	r.stack = packetstack.New(life, dev, r)
	if err := r.stack.Start(); err != nil {
		r.Close()
		return r, fmt.Errorf("启动 macOS 接管协议栈：%w", err)
	}
	return r, nil
}

func (r *macSystemCapture) writeFrame(kind byte, payload []byte) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	return mactun.WriteFrame(r.stdin, kind, payload)
}

func (r *macSystemCapture) waitProcess(parent context.Context) {
	go func() {
		<-parent.Done()
		r.Close()
	}()
	err := r.cmd.Wait()
	r.closeDoneOnce(err)
}

func (r *macSystemCapture) closeDoneOnce(err error) {
	r.doneOnce.Do(func() {
		if err != nil && r.life.Err() == nil {
			r.mu.Lock()
			if r.err == nil {
				r.err = err
			}
			r.mu.Unlock()
		}
		close(r.done)
	})
}

func (r *macSystemCapture) cleanupFailed() {
	if r.stdin != nil {
		_ = r.stdin.Close()
	}
	if r.stdout != nil {
		_ = r.stdout.Close()
	}
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		_ = r.cmd.Wait()
	}
	if r.logFile != nil {
		_ = r.logFile.Close()
	}
}

func macRoutePrefixes(configs []CaptureConfig) ([]string, []netpolicy.Range, string, error) {
	var ranges []netpolicy.Range
	for _, c := range configs {
		if c.Active != nil && !c.Active() {
			continue
		}
		ranges = append(ranges, c.Networks...)
	}
	prefixes, err := netpolicy.ResourcePrefixes(ranges)
	if err != nil {
		return nil, nil, "", err
	}
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return out, ranges, strings.Join(out, ","), nil
}

func (r *macSystemCapture) Reconcile(ctx context.Context, configs []CaptureConfig) error {
	r.opMu.Lock()
	defer r.opMu.Unlock()
	r.mu.Lock()
	closed := r.closed
	oldKey := r.prefixKey
	r.mu.Unlock()
	if closed || r.life.Err() != nil {
		return net.ErrClosed
	}
	prefixes, known, key, err := macRoutePrefixes(configs)
	if err != nil {
		return err
	}
	if len(prefixes) == 0 {
		return errors.New("可接管的 IPv4 网段为空")
	}
	if key == oldKey {
		r.mu.Lock()
		r.known = known
		r.mu.Unlock()
		return nil
	}
	payload, err := mactun.EncodeConfig(mactun.Config{LocalIP: "10.255.255.1", MTU: packetstack.MTU, Prefixes: prefixes})
	if err != nil {
		return err
	}
	if err := r.writeFrame(mactun.FrameConfig, payload); err != nil {
		return err
	}
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case ack := <-r.ackCh:
		if ack.Error != "" {
			return errors.New(ack.Error)
		}
	case <-timer.C:
		return errors.New("等待 macOS 路由同步确认超时")
	case <-r.life.Done():
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	r.mu.Lock()
	if !r.closed {
		r.prefixKey = key
		r.known = known
	}
	r.mu.Unlock()
	return nil
}

func (r *macSystemCapture) Done() <-chan struct{} { return r.done }

func (r *macSystemCapture) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func (r *macSystemCapture) Close() error {
	var result error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		r.cancel()
		// 先发停止帧再关闭 stdin：助手收到 EOF/Stop 会主动删路由并关闭 utun。
		_ = r.writeFrame(mactun.FrameStop, nil)
		_ = r.stdin.Close()

		if r.stack != nil {
			// 若 stdout 还在阻塞读，超时后强制关闭 stdout 让 packetstack readLoop 退出。
			closedOut := make(chan struct{})
			go func() {
				timer := time.NewTimer(1500 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-r.done:
				case <-timer.C:
					_ = r.stdout.Close()
				}
				close(closedOut)
			}()
			_ = r.stack.Close()
			_ = r.stdout.Close()
			<-closedOut
		} else {
			_ = r.stdout.Close()
		}

		timer := time.NewTimer(4 * time.Second)
		select {
		case <-r.done:
			timer.Stop()
		case <-timer.C:
			_ = r.cmd.Process.Kill()
			select {
			case <-r.done:
			case <-time.After(2 * time.Second):
			}
		}
		if r.logFile != nil {
			_ = r.logFile.Close()
		}
		r.closeDoneOnce(nil)
	})
	return result
}

type macPipeDevice struct{ r *macSystemCapture }

func (d *macPipeDevice) ReadPacket() ([]byte, error) {
	for {
		kind, payload, err := mactun.ReadFrame(d.r.stdout)
		if err != nil {
			return nil, err
		}
		switch kind {
		case mactun.FramePacket:
			return payload, nil
		case mactun.FrameConfigAck:
			var ack mactun.ConfigAck
			if json.Unmarshal(payload, &ack) == nil {
				select {
				case d.r.ackCh <- ack:
				default:
				}
			}
		case mactun.FrameError:
			return nil, errors.New(string(payload))
		}
	}
}

func (d *macPipeDevice) WritePacket(pkt []byte) error {
	return d.r.writeFrame(mactun.FramePacket, pkt)
}

func (r *macSystemCapture) routeContext() (context.Context, context.CancelFunc) {
	original := (&net.Dialer{Timeout: 10 * time.Second}).DialContext
	r.mu.Lock()
	known := append([]netpolicy.Range(nil), r.known...)
	r.mu.Unlock()
	ctx := vpn.WithCapturedOwnership(vpn.WithOriginalDial(r.life, original), known)
	return context.WithTimeout(ctx, 15*time.Second)
}

func (r *macSystemCapture) NewConnection(_ context.Context, incoming net.Conn, metadata M.Metadata) error {
	select {
	case r.slots <- struct{}{}:
	default:
		return errors.New("接管连接数已达上限")
	}
	defer func() { <-r.slots }()

	ctx, cancel := r.routeContext()
	upstream, err := r.dial(ctx, "tcp4", metadata.Destination.String())
	cancel()
	if err != nil {
		return err
	}
	defer upstream.Close()
	stop := context.AfterFunc(r.life, func() { _ = incoming.Close(); _ = upstream.Close() })
	defer stop()
	proxy.Relay(incoming, upstream)
	return nil
}

func (r *macSystemCapture) NewPacketConnection(_ context.Context, _ N.PacketConn, _ M.Metadata) error {
	return errors.New("macOS 应用接管暂未支持 UDP")
}

func (r *macSystemCapture) NewError(_ context.Context, err error) {
	if err != nil && r.life.Err() == nil {
		r.mu.Lock()
		if r.err == nil {
			r.err = err
		}
		r.mu.Unlock()
	}
	go r.Close()
}
