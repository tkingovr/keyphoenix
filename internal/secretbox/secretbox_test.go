package secretbox

import (
	"bytes"
	"testing"
)

func ring(t *testing.T, purpose string) *Keyring {
	t.Helper()
	id := NewKeyID()
	return &Keyring{Purpose: purpose, Current: id, Keys: map[string][]byte{id: NewKey()}}
}

func TestSealOpen(t *testing.T) {
	keys := ring(t, "test")
	b, err := New(keys)
	if err != nil {
		t.Fatal(err)
	}
	sealed := b.Seal([]byte("private"), "record-1")
	if bytes.Contains(sealed, []byte("private")) {
		t.Fatal("sealed value contains the plain text")
	}
	if got, err := b.Open(sealed, "record-1"); err != nil || string(got) != "private" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := b.Open(sealed, "record-2"); err == nil {
		t.Error("value opened under another record")
	}
	other, _ := New(ring(t, "other"))
	if _, err := other.Open(sealed, "record-1"); err == nil {
		t.Error("value opened with another data key")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(sealed, "record-1"); err == nil {
		t.Error("altered value opened")
	}
	if _, err := b.Open([]byte{9}, "record-1"); err == nil {
		t.Error("unknown format opened")
	}
}

// A value sealed before a new data key was added must still open, and new
// values must use the new key.
func TestOlderDataKeysStillOpen(t *testing.T) {
	keys := ring(t, "test")
	old, _ := New(keys)
	sealed := old.Seal([]byte("private"), "r")
	keys.Current = NewKeyID()
	keys.Keys[keys.Current] = NewKey()
	b, err := New(keys)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Open(sealed, "r"); err != nil || string(got) != "private" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := old.Open(b.Seal([]byte("x"), "r"), "r"); err == nil {
		t.Error("the new value was sealed with the old key")
	}
}

func TestWrapKey(t *testing.T) {
	master, key, id := NewKey(), NewKey(), NewKeyID()
	wrapped, err := WrapKey(master, ConnectionKeys, id, key)
	if err != nil || bytes.Contains(wrapped, key) {
		t.Fatal("wrap failed or left the key readable", err)
	}
	if got, err := UnwrapKey(master, ConnectionKeys, id, wrapped); err != nil || !bytes.Equal(got, key) {
		t.Fatal("unwrap", err)
	}
	if _, err := UnwrapKey(NewKey(), ConnectionKeys, id, wrapped); err != ErrMasterKey {
		t.Errorf("another master key: %v", err)
	}
	if _, err := UnwrapKey(master, AuditChain, id, wrapped); err == nil {
		t.Error("unwrapped for another purpose")
	}
	if _, err := UnwrapKey(master, ConnectionKeys, NewKeyID(), wrapped); err == nil {
		t.Error("unwrapped under another ID")
	}
	next := NewKey()
	moved, err := Rewrap(master, next, ConnectionKeys, id, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnwrapKey(next, ConnectionKeys, id, moved); err != nil || !bytes.Equal(got, key) {
		t.Fatal("rewrap changed the data key", err)
	}
	if _, err := UnwrapKey(master, ConnectionKeys, id, moved); err == nil {
		t.Error("the old master key still opens the rewrapped key")
	}
}
