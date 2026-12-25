// Package selfcert makes the certificates Keyphoenix signs in with.
package selfcert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // Entra identifies certificates by SHA-1 thumbprint; nothing is protected by it.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"strings"
	"time"

	"github.com/tkingovr/keyphoenix/internal/connector"
)

// Validity is how long a certificate lasts.
const Validity = 365 * 24 * time.Hour

// New makes a key pair and a self-signed certificate for it.
func New(name string, now time.Time) (*connector.Identity, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject:   pkix.Name{CommonName: name},
		NotBefore: now.Add(-5 * time.Minute), // allow for clocks that run behind
		NotAfter:  now.Add(Validity),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &connector.Identity{Certificate: cert, Key: key}, nil
}

// Thumbprint returns the form that the Entra admin center shows.
func Thumbprint(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
