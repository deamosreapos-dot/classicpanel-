package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"classicpanel/internal/store"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// HashPassword hashes a plaintext password with Argon2id.
func HashPassword(password string) (string, error) {
	if len(password) < 6 {
		return "", errors.New("password must be at least 6 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword checks a plaintext password against a stored Argon2id hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, iter uint32
	var par uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &iter, &par); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	derived := argon2.IDKey([]byte(password), salt, iter, mem, par, uint32(len(expected)))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// HashMailPassword produces a Dovecot-compatible {SSHA512} password hash.
func HashMailPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := sha512.New()
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(salt)
	digest := h.Sum(nil)
	combined := append(digest, salt...)
	return "{SSHA512}" + base64.StdEncoding.EncodeToString(combined), nil
}

// GenerateToken returns a cryptographically random hex string of nBytes*2 chars.
func GenerateToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateLoginKey creates a DirectAdmin-style scoped API Login Key.
func GenerateLoginKey() (rawKey, prefix, keyHash string, err error) {
	tok, err := GenerateToken(24)
	if err != nil {
		return "", "", "", err
	}
	rawKey = "cpk_" + tok
	prefix = rawKey[:12]
	keyHash = HashLoginKey(rawKey)
	return rawKey, prefix, keyHash, nil
}

// HashLoginKey hashes a raw Login Key with SHA-256 for database lookup.
func HashLoginKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

// CanAccessLevel determines whether a user can switch to the given panel level.
func CanAccessLevel(u *store.User, level string) bool {
	if u == nil {
		return false
	}
	switch level {
	case store.RoleAdmin:
		return u.Role == store.RoleAdmin
	case store.RoleReseller:
		return u.Role == store.RoleAdmin || u.Role == store.RoleReseller
	case store.RoleUser:
		return true
	default:
		return false
	}
}

// CanImpersonate checks if actor is allowed to use DirectAdmin's "Login As" on target.
func CanImpersonate(actor, target *store.User) bool {
	if actor == nil || target == nil || actor.ID == target.ID {
		return false
	}
	if actor.Role == store.RoleAdmin {
		return true
	}
	if actor.Role == store.RoleReseller && target.Role == store.RoleUser && target.CreatorID == actor.ID {
		return true
	}
	return false
}

// ClientIP returns the remote IP address without port.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}
