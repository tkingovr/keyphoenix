// Package secretbox derives purpose-specific keys from the master key and
// encrypts the few private values Keyphoenix must keep: its own sign-in keys.
package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Box encrypts with AES-256-GCM.
type Box struct {
	aead  cipher.AEAD
	keyID []byte
}

// KeyID names a master key without revealing it. It is stored with everything
// the key protects, so that a later release can add key rotation.
func KeyID(master []byte) (string, error) {
	id, err := DeriveKey(master, "key-id")
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:4]), nil
}

// DeriveKey returns a 32-byte key for one purpose.
func DeriveKey(master []byte, purpose string) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, "keyphoenix/"+purpose, 32)
}

// New returns a Box for one purpose.
func New(master []byte, purpose string) (*Box, error) {
	key, err := DeriveKey(master, purpose)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	id, err := KeyID(master)
	if err != nil {
		return nil, err
	}
	return &Box{aead, []byte(id)}, nil
}

// Seal encrypts plain and puts the key ID in front. The same context must be given to Open, so a sealed
// value copied to another record cannot be used there.
func (b *Box) Seal(plain []byte, context string) []byte {
	return b.aead.Seal(bytes.Clone(b.keyID), nil, plain, []byte(context))
}

// Open decrypts a value made by Seal.
func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	sealed, ok := bytes.CutPrefix(sealed, b.keyID)
	if !ok {
		return nil, errors.New("cannot decrypt: made with another master key")
	}
	plain, err := b.aead.Open(nil, nil, sealed, []byte(context))
	if err != nil {
		return nil, errors.New("cannot decrypt: wrong master key or altered data")
	}
	return plain, nil
}

// NewMasterKey returns 32 random bytes.
func NewMasterKey() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails; see crypto/rand
	return b
}
