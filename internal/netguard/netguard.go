// Package netguard makes the only HTTP clients Keyphoenix may use to reach
// other systems. A client reaches named hosts over HTTPS and nothing else, so a
// crafted address cannot turn the server against its own network.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// Ranges that Go's own address checks do not cover.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT, also some cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("64:ff9b::/96"),    // IPv4 inside IPv6 (NAT64)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // same, local use
	netip.MustParsePrefix("2002::/16"),       // IPv4 inside IPv6 (6to4)
	netip.MustParsePrefix("fec0::/10"),       // old site-local
}

// Public reports whether ip is an ordinary internet address.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	return !slices.ContainsFunc(blocked, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Client returns an HTTP client limited to the given host names. It follows no
// redirects and ignores proxy settings: a proxy would resolve the name itself,
// which would put the final address out of reach of the check.
func Client(hosts ...string) *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		// Runs after name resolution, for every address tried.
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error { return checkAddress(address) },
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &hostFilter{hosts, &http.Transport{
			DialContext:         dialer.DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     time.Minute,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
	}
}

func checkAddress(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !Public(ap.Addr()) {
		return fmt.Errorf("%s is not a public internet address", ap.Addr())
	}
	return nil
}

type hostFilter struct {
	hosts []string
	next  http.RoundTripper
}

func (f *hostFilter) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || !slices.Contains(f.hosts, r.URL.Host) {
		return nil, fmt.Errorf("requests to %s://%s are not allowed", r.URL.Scheme, r.URL.Host)
	}
	return f.next.RoundTrip(r)
}
