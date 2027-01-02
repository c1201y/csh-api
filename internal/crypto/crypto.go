// Package crypto collects the hashing/signing primitives used by the backend.
package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

// SHA256Hex returns the lower-case hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HMAC returns the raw HMAC digest with the requested hash constructor.
func HMAC(key []byte, data []byte, newHash func() hash.Hash) []byte {
	mac := hmac.New(newHash, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// HMACSHA256 returns raw HMAC-SHA256.
func HMACSHA256(key, data []byte) []byte {
	return HMAC(key, data, sha256.New)
}

// HMACSHA256Hex returns hex-encoded HMAC-SHA256.
func HMACSHA256Hex(key, data []byte) string {
	return hex.EncodeToString(HMACSHA256(key, data))
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}
