package netguard

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"20.190.128.1": true, "2603:1006::1": true,
		"127.0.0.1": false, "::1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "fe80::1": false, "fd00:ec2::254": false, "100.100.100.200": false,
		"0.0.0.0": false, "::": false, "224.0.0.1": false, "255.255.255.255": false,
		"::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false, "64:ff9b::a9fe:a9fe": false, "2002:7f00:1::": false,
	} {
		if got := Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Public(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestClientRefuses(t *testing.T) {
	c := Client("allowed.example", "localhost")
	for url, want := range map[string]string{
		"http://allowed.example/":            "not allowed",
		"https://other.example/":             "not allowed",
		"https://allowed.example:8443/":      "not allowed",
		"https://allowed.example.evil.test/": "not allowed",
		// An allowed name that resolves to an inside address.
		"https://localhost/": "not a public internet address",
	} {
		_, err := c.Get(url)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("GET %s: %v, want %q", url, err, want)
		}
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewTLSServer(http.RedirectHandler("https://allowed.example/", http.StatusFound))
	defer srv.Close()
	c := Client(strings.TrimPrefix(srv.URL, "https://"))
	c.Transport = srv.Client().Transport // the test server is on a loopback address
	if _, err := c.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Fatalf("redirect: %v", err)
	}
}

// An exception covers one host and port. The same address by another name or
// port stays blocked.
func TestExceptionIsExact(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	address := strings.TrimPrefix(srv.URL, "https://") // 127.0.0.1 and a port
	port := address[strings.LastIndex(address, ":"):]
	c := ClientWith([]string{address}, address, "localhost"+port, "127.0.0.1")
	for url, want := range map[string]string{
		"https://" + address:       "certificate", // it got through to the server
		"https://localhost" + port: "not a public internet address",
		"https://127.0.0.1":        "not a public internet address",
	} {
		if _, err := c.Get(url); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("GET %s: %v, want %q", url, err, want)
		}
	}
}
