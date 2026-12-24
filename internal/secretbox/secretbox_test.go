package secretbox

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	master := NewMasterKey()
	b, err := New(master, "test")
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
	other, _ := New(master, "other")
	if _, err := other.Open(sealed, "record-1"); err == nil {
		t.Error("value opened with a key for another purpose")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(sealed, "record-1"); err == nil {
		t.Error("altered value opened")
	}
}
