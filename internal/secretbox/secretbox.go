// Package secretbox encrypts the few private values Keyphoenix must keep.
//
// Values are encrypted with data keys: random keys that are stored in the
// database, each wrapped (encrypted) by a key that stays outside it. There are
// two of those, so that the web server cannot sign in to a provider: the master
// key wraps the audit keys, and the worker key, which only the worker process
// has, wraps the key that encrypts connection keys. Replacing either means
// wrapping data keys again, not re-encrypting what they protect.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
)

// Purposes of data keys. A key wrapped for one purpose cannot be unwrapped
// for another.
const (
	ConnectionKeys   = "connection-keys"   // encrypts Keyphoenix's own sign-in keys
	AuditChain       = "audit-chain"       // authenticates audit entries
	AuditCheckpoints = "audit-checkpoints" // seed of the key that signs audit checkpoints
	AlertChannels    = "alert-channels"    // encrypts webhook addresses and their signing keys
)

// Purposes lists every data key an installation has.
var Purposes = append(slices.Clone(MasterPurposes), WorkerPurposes...)

// Which outside key wraps the data keys of which purpose.
var (
	MasterPurposes = []string{AuditChain, AuditCheckpoints, AlertChannels}
	WorkerPurposes = []string{ConnectionKeys}
)

// KeyLen is the length of the master key and of every data key.
const KeyLen = 32

// KeyID names a master key without revealing it. It is stored with every data
// key that the master key wraps.
func KeyID(master []byte) (string, error) {
	id, err := DeriveKey(master, "key-id")
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:4]), nil
}

// DeriveKey returns a 32-byte key for one purpose.
func DeriveKey(master []byte, purpose string) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, "keyphoenix/"+purpose, KeyLen)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func wrapper(master []byte) (cipher.AEAD, error) {
	if len(master) != KeyLen {
		return nil, errors.New("the wrapping key must be 32 bytes")
	}
	key, err := DeriveKey(master, "key-wrap")
	if err != nil {
		return nil, err
	}
	return gcm(key)
}

func wrapContext(purpose, id string) []byte {
	return []byte("keyphoenix/data-key/" + purpose + "/" + id)
}

// NewKeyID returns a random name for a data key.
func NewKeyID() string {
	b := make([]byte, idLen)
	_, _ = rand.Read(b) // never fails; see crypto/rand
	return hex.EncodeToString(b)
}

// WrapKey encrypts a data key with the master key. The purpose and ID are
// bound in, so a wrapped key cannot stand in for another.
func WrapKey(master []byte, purpose, id string, key []byte) ([]byte, error) {
	aead, err := wrapper(master)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, key, wrapContext(purpose, id)), nil
}

// Errors that mean a data key could not be unwrapped.
var (
	ErrMasterKey = errors.New("the master key does not match this database; restore the original KEYPHOENIX_MASTER_KEY")
	ErrWorkerKey = errors.New("the worker key does not match this database; restore the original KEYPHOENIX_WORKER_KEY")
)

// UnwrapKey decrypts a data key made by WrapKey.
func UnwrapKey(master []byte, purpose, id string, wrapped []byte) ([]byte, error) {
	aead, err := wrapper(master)
	if err != nil {
		return nil, err
	}
	key, err := aead.Open(nil, nil, wrapped, wrapContext(purpose, id))
	if err != nil || len(key) != KeyLen {
		if slices.Contains(WorkerPurposes, purpose) {
			return nil, ErrWorkerKey
		}
		return nil, ErrMasterKey
	}
	return key, nil
}

// Keyring holds the data keys of one purpose. New values use Current; older
// keys stay so that what they protected can still be read.
type Keyring struct {
	Purpose string
	Current string
	Keys    map[string][]byte
}

// Key returns the current key.
func (k *Keyring) Key() []byte { return k.Keys[k.Current] }

// A sealed value is: version, data key ID, nonce and ciphertext.
const (
	version = 1
	idLen   = 8
)

// Box encrypts with AES-256-GCM.
type Box struct {
	current []byte // raw ID of the key that seals
	aeads   map[string]cipher.AEAD
}

// New returns a Box that seals with the keyring's current key and opens with
// any of its keys.
func New(ring *Keyring) (*Box, error) {
	b := &Box{aeads: map[string]cipher.AEAD{}}
	for id, key := range ring.Keys {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != idLen || len(key) != KeyLen {
			return nil, errors.New("unusable data key")
		}
		aead, err := gcm(key)
		if err != nil {
			return nil, err
		}
		b.aeads[string(raw)] = aead
		if id == ring.Current {
			b.current = raw
		}
	}
	if b.current == nil {
		return nil, errors.New("no current data key for " + ring.Purpose)
	}
	return b, nil
}

// Seal encrypts plain. The same context must be given to Open, so a sealed
// value copied to another record cannot be used there.
func (b *Box) Seal(plain []byte, context string) []byte {
	head := append([]byte{version}, b.current...)
	return b.aeads[string(b.current)].Seal(head, nil, plain, []byte(context))
}

// Open decrypts a value made by Seal.
func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	if len(sealed) < 1+idLen || sealed[0] != version {
		return nil, errors.New("cannot decrypt: unknown format")
	}
	aead := b.aeads[string(sealed[1:1+idLen])]
	if aead == nil {
		return nil, errors.New("cannot decrypt: made with a data key that this installation does not have")
	}
	plain, err := aead.Open(nil, nil, sealed[1+idLen:], []byte(context))
	if err != nil {
		return nil, errors.New("cannot decrypt: wrong key or altered data")
	}
	return plain, nil
}

// NewKey returns 32 random bytes: a master key or a data key.
func NewKey() []byte {
	b := make([]byte, KeyLen)
	_, _ = rand.Read(b) // never fails; see crypto/rand
	return b
}

// Rewrap moves a wrapped data key from one master key to another.
func Rewrap(from, to []byte, purpose, id string, wrapped []byte) ([]byte, error) {
	key, err := UnwrapKey(from, purpose, id, wrapped)
	if err != nil {
		return nil, err
	}
	out, err := WrapKey(to, purpose, id, key)
	clear(key)
	return out, err
}
