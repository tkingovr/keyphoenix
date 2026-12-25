package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// OWASP's recommended minimum for argon2id: 19 MiB, 2 passes, 1 lane.
const (
	argonMemory = 19 * 1024
	argonTime   = 2
	saltLen     = 16
	hashLen     = 32
)

// hashing limits how much memory simultaneous sign-ins can use.
var hashing = make(chan struct{}, 8)

func derive(password string, salt []byte) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, 1, hashLen)
}

func hashPassword(password string) string {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)
	e := base64.RawStdEncoding
	return fmt.Sprintf("argon2id$m=%d,t=%d,p=1$%s$%s", argonMemory, argonTime, e.EncodeToString(salt), e.EncodeToString(derive(password, salt)))
}

func checkPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[1] != fmt.Sprintf("m=%d,t=%d,p=1", argonMemory, argonTime) {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	return err1 == nil && err2 == nil && subtle.ConstantTimeCompare(derive(password, salt), want) == 1
}

// nobody is checked when a username does not exist, so that the answer takes
// as long as for a real one.
var nobody = hashPassword(rand.Text())

func validatePassword(password, username string) error {
	switch n := utf8.RuneCountInString(password); {
	case n < 12:
		return errors.New("Use at least 12 characters for the password.")
	case n > 200:
		return errors.New("Use at most 200 characters for the password.")
	case strings.Contains(strings.ToLower(password), username):
		return errors.New("The password must not contain the username.")
	}
	return nil
}
