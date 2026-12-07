// Tests for the --version line format and the trusted-proxy list.
package main

import (
	"net/netip"
	"runtime"
	"testing"
)

// versionLine is "<name> <version> (<goos>/<goarch>)": "dev" unstamped (as
// under go test), the build script's stamp otherwise.
func TestVersionLine(t *testing.T) {
	plat := "(" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if got, want := versionLine(), "resolver dev "+plat; got != want {
		t.Fatalf("unstamped: got %q, want %q", got, want)
	}
	old := version
	version = "0.1.0+abc1234"
	t.Cleanup(func() { version = old })
	if got, want := versionLine(), "resolver 0.1.0+abc1234 "+plat; got != want {
		t.Fatalf("stamped: got %q, want %q", got, want)
	}
}

// trusts runs each address through the predicate RESOLVER_TRUSTED_PROXIES=v
// yields and compares with want (address -> trusted).
func trusts(t *testing.T, v string, want map[string]bool) {
	t.Helper()
	trusted, err := trustedProxies(v)
	if err != nil {
		t.Fatalf("%q: %v", v, err)
	}
	for addr, w := range want {
		if got := trusted(netip.MustParseAddr(addr)); got != w {
			t.Errorf("%q: trusted(%s) = %v, want %v", v, addr, got, w)
		}
	}
}

// Unset trusts the internal network only: loopback and private peers.
func TestTrustedProxiesDefault(t *testing.T) {
	for _, v := range []string{"", "  "} {
		trusts(t, v, map[string]bool{
			"127.0.0.1": true, "::1": true,
			"10.1.2.3": true, "172.20.0.9": true, "192.168.1.1": true, "fd00::1": true,
			"203.0.113.7": false, "2001:db8::1": false, "169.254.1.1": false,
		})
	}
}

func TestTrustedProxiesNone(t *testing.T) {
	for _, v := range []string{"none", " None "} {
		trusts(t, v, map[string]bool{"127.0.0.1": false, "10.1.2.3": false, "203.0.113.7": false})
	}
}

// A list trusts exactly its entries: the private default no longer applies.
func TestTrustedProxiesList(t *testing.T) {
	trusts(t, "203.0.113.7, 10.0.0.0/8,fd00:1::/64", map[string]bool{
		"203.0.113.7": true, "203.0.113.8": false,
		"10.9.9.9": true, "192.168.1.1": false, "127.0.0.1": false,
		"fd00:1::5": true, "fd00:2::5": false,
	})
}

// A bad entry is an error, never a silently shorter list.
func TestTrustedProxiesRejectsBadEntry(t *testing.T) {
	for _, v := range []string{"gateway", "10.0.0.1,gateway", "10.0.0.0/33", "10.0.0.1,", "none,10.0.0.1"} {
		if _, err := trustedProxies(v); err == nil {
			t.Errorf("%q: want an error", v)
		}
	}
}
