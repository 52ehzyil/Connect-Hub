//go:build darwin

package desktop

// macOS 的资源 TUN 只把内网资源网段路由到 utun，不修改默认路由（0.0.0.0/0）。
// 系统代理指向回环地址 127.0.0.1，永远不会命中内网路由进入 utun，因此启用
// 应用接管时无需改动系统代理（也避免了 macOS 切换系统代理要求管理员授权）。
func suspendProxyForResourceTUN(string, string, func(string)) (func() error, error) {
	return func() error { return nil }, nil
}

func recoverResourceProxy(string) error { return nil }
func systemProxyOwned(string) bool      { return systemProxyEnabled() }

func systemProxyForeign(string) bool { return false }

func systemProxyState(string) string { return "" }
