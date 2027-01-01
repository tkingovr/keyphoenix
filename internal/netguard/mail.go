package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/smtp"
	"time"
)

// Mail connects to a mail server and returns once the connection is encrypted.
// It never continues without encryption. The address is an exact host:port that
// may be inside the network, so it must come from the operator's configuration.
// roots is nil for the system's certificate authorities.
//
// The connection closes by itself after limit, whatever state it is in.
func Mail(ctx context.Context, address string, implicitTLS bool, roots *x509.CertPool, limit time.Duration) (*smtp.Client, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots}
	c, err := func() (*smtp.Client, error) {
		if err := conn.SetDeadline(time.Now().Add(limit)); err != nil {
			return nil, err
		}
		if implicitTLS {
			secure := tls.Client(conn, config)
			if err := secure.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			return smtp.NewClient(secure, host)
		}
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			return nil, err
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return nil, ErrNoTLS
		}
		return c, c.StartTLS(config)
	}()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

// ErrNoTLS means that a mail server offers no encryption.
var ErrNoTLS = errors.New("the mail server does not offer STARTTLS")
