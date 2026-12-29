package desktop

import (
	"testing"
)

func TestSystemProxyServerStringAndParse(t *testing.T) {
	const addr = "127.0.0.1:1080"
	want := "http=127.0.0.1:1080;https=127.0.0.1:1080;socks=127.0.0.1:1080"
	if got := systemProxyServerString(addr); got != want {
		t.Fatalf("server string = %q, want %q", got, want)
	}
	for _, tc := range []struct {
		in   string
		want string
	}{
		{want, addr},
		{"socks=127.0.0.1:1080;http=127.0.0.1:1080", addr},
		{"socks=127.0.0.1:1080", addr},
		{"127.0.0.1:1080", addr},
		{" http = http://127.0.0.1:1080 ; socks = socks5://127.0.0.1:1080 ", addr},
		{"https=127.0.0.1:1080", addr},
	} {
		if got := proxyAddressFromServer(tc.in); got != tc.want {
			t.Fatalf("proxyAddressFromServer(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOwnsProxyAcceptsLegacyAndMultiProtocol(t *testing.T) {
	const addr = "127.0.0.1:1080"
	for _, server := range []string{systemProxyServerString(addr), "socks=" + addr, addr, "socks=127.0.0.1:1080;http=127.0.0.1:1080"} {
		if !ownsProxy(captureProxySnapshot{Enabled: 1, Server: server}, addr) {
			t.Fatalf("expected owned: %q", server)
		}
	}
	for _, s := range []captureProxySnapshot{
		{Enabled: 0, Server: systemProxyServerString(addr)},
		{Enabled: 1, Server: "http=127.0.0.1:8080;https=127.0.0.1:8080"},
		{Enabled: 1, Server: "http=10.0.0.1:1080;https=10.0.0.1:1080"},
		{Enabled: 1, Server: "http=127.0.0.1:1080;https=10.0.0.1:1080"},
	} {
		if ownsProxy(s, addr) {
			t.Fatalf("unexpected owned: %+v", s)
		}
	}
}

func TestLegacySocksJournalStillRestores(t *testing.T) {
	path := systemProxyJournalPath(t.TempDir())
	f := &fakeProxy{enabled: 1, server: "socks=127.0.0.1:1080", override: "<local>"}
	legacy := systemProxyRecord{
		Before:    captureProxySnapshot{Enabled: 1, Server: "http://10.0.0.9:3128", Override: "*.corp"},
		Installed: captureProxySnapshot{Enabled: 1, Server: "socks=127.0.0.1:1080", Override: "<local>"},
	}
	if err := writeSystemProxyRecord(path, legacy); err != nil {
		t.Fatal(err)
	}
	if err := restoreSystemProxyJournaled(path, f.ops()); err != nil {
		t.Fatalf("legacy journal restore failed: %v", err)
	}
	if f.server != "http://10.0.0.9:3128" || f.override != "*.corp" {
		t.Fatalf("legacy user value not restored: %q %q", f.server, f.override)
	}
	if installed, ok := systemProxyJournalInstalled(t.TempDir()); ok || installed != "" {
		t.Fatal("unexpected empty-dir record")
	}
}
