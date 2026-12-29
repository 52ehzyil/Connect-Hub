//go:build darwin

package mactun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
)

func runNetTool(tool string, args ...string) (string, error) {
	out, err := exec.Command(tool, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s：%v（%s）", tool, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func ConfigureInterface(ifname, localIP string, mtu int) error {
	if localIP == "" {
		localIP = "10.255.255.1"
	}
	if mtu <= 0 {
		mtu = 1400
	}
	if _, err := runNetTool("/sbin/ifconfig", ifname, "inet", localIP, localIP, "netmask", "255.255.255.255", "up"); err != nil {
		return err
	}
	_, err := runNetTool("/sbin/ifconfig", ifname, "mtu", fmt.Sprint(mtu))
	return err
}

// routeUsesInterface asks the kernel routing table which interface a CIDR
// currently points to, so deletion never touches a third-party route.
func routeUsesInterface(prefix string, ifname string) bool {
	out, err := runNetTool("/sbin/route", "-n", "get", prefix)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") && strings.TrimSpace(strings.TrimPrefix(line, "interface:")) == ifname {
			return true
		}
	}
	return false
}

// SyncRoutes reconciles interface-bound IPv4 routes from current to want.
// New routes are added before stale ones are removed.
func SyncRoutes(ifname string, current, want []string) ([]string, error) {
	valid := make(map[string]bool, len(want))
	clean := make([]string, 0, len(want))
	for _, p := range want {
		pref, err := netip.ParsePrefix(p)
		if err != nil || !pref.Addr().Is4() {
			return nil, fmt.Errorf("非法 IPv4 网段：%s", p)
		}
		p = pref.Masked().String()
		if !valid[p] {
			valid[p] = true
			clean = append(clean, p)
		}
	}
	sort.Strings(clean)

	var errs []string
	for _, p := range clean {
		if routeUsesInterface(p, ifname) {
			continue
		}
		if _, err := runNetTool("/sbin/route", "-n", "add", "-net", p, "-interface", ifname); err != nil {
			if !routeUsesInterface(p, ifname) {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return current, fmt.Errorf("下发路由失败：%s", strings.Join(errs, "; "))
	}

	wanted := make(map[string]bool, len(clean))
	for _, p := range clean {
		wanted[p] = true
	}
	var stale []string
	for _, p := range current {
		p = strings.TrimSpace(p)
		if p != "" && !wanted[p] {
			stale = append(stale, p)
		}
	}
	if err := RemoveRoutes(ifname, stale); err != nil {
		return clean, err
	}
	return clean, nil
}

// RemoveRoutes deletes only routes that still point to this utun interface.
func RemoveRoutes(ifname string, prefixes []string) error {
	var errs []string
	for _, p := range prefixes {
		if !routeUsesInterface(p, ifname) {
			continue
		}
		if _, err := runNetTool("/sbin/route", "-n", "delete", "-net", p, "-interface", ifname); err != nil {
			if routeUsesInterface(p, ifname) {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("回收路由失败：%s", strings.Join(errs, "; "))
	}
	return nil
}
