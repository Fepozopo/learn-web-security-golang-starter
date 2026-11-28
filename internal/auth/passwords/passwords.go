package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// MaxLength is the maximum number of Unicode code points in a password.
const MaxLength = 128

const (
	argon2idVersion    = argon2.Version
	argon2idSaltLength = 16
	argon2idKeyLength  = 32
	argon2idMemoryKiB  = 19 * 1024
	argon2idIterations = 2
	argon2idLanes      = 1
)

// Hash returns a salted Argon2id hash of password, or an error if the password
// exceeds MaxLength or a salt cannot be generated.
func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	salt := make([]byte, argon2idSaltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argon2idIterations, argon2idMemoryKiB, argon2idLanes, argon2idKeyLength)
	return encodeArgon2idHash(argon2idHash{
		version:     argon2idVersion,
		memoryKiB:   argon2idMemoryKiB,
		iterations:  argon2idIterations,
		parallelism: argon2idLanes,
		salt:        salt,
		derivedKey:  key,
	}), nil
}

// Verify reports whether password matches an Argon2id or legacy SHA-256 hash.
// Passwords exceeding MaxLength and malformed or unsupported hashes are rejected.
func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	if expectedHash, ok := decodeLegacyHash(encodedHash); ok {
		candidateHash := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
	}
	passwordHash, ok := parseArgon2idHash(encodedHash)
	if !ok || passwordHash.version != argon2.Version {
		return false
	}
	candidateKey := argon2.IDKey([]byte(password), passwordHash.salt, passwordHash.iterations, passwordHash.memoryKiB, passwordHash.parallelism, uint32(len(passwordHash.derivedKey)))
	return subtle.ConstantTimeCompare(candidateKey, passwordHash.derivedKey) == 1
}

// NeedsRehash reports whether a valid encoded hash differs from the current
// Argon2id policy. Malformed hashes are not eligible for rehashing.
func NeedsRehash(encodedHash string) bool {
	if _, ok := decodeLegacyHash(encodedHash); ok {
		return true
	}
	hash, ok := parseArgon2idHash(encodedHash)
	return ok && (hash.version != argon2idVersion ||
		hash.memoryKiB != argon2idMemoryKiB ||
		hash.iterations != argon2idIterations ||
		hash.parallelism != argon2idLanes ||
		len(hash.derivedKey) != argon2idKeyLength)
}
