package passwords

import (
	"strings"
	"testing"
)

// TestHashAndVerifyPassword checks that a new hash authenticates only its password.
func TestHashAndVerifyPassword(t *testing.T) {
	passwordHash, err := Hash("password123")
	if err != nil {
		t.Fatal(err)
	}
	if !Verify("password123", passwordHash) {
		t.Fatal("Verify() rejected the password used to create the hash")
	}
	if Verify("wrong-password", passwordHash) {
		t.Fatal("Verify() accepted the wrong password")
	}
}

// TestHashFormatAndSalt checks the configured Argon2id format and fresh salts.
func TestHashFormatAndSalt(t *testing.T) {
	first, err := Hash("password")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Hash("password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("Hash(password) returned unexpected format %q", first)
	}
	parsed, ok := parseArgon2idHash(first)
	if !ok || len(parsed.salt) != 16 || len(parsed.derivedKey) != 32 {
		t.Fatalf("Hash(password) returned invalid salt or key lengths: salt=%d key=%d", len(parsed.salt), len(parsed.derivedKey))
	}
	other, ok := parseArgon2idHash(second)
	if !ok || string(parsed.salt) == string(other.salt) {
		t.Fatal("Hash(password) did not produce distinct valid salts")
	}
}

// TestVerifyLegacyAndInvalidHashes checks legacy compatibility and hash rejection.
func TestVerifyLegacyAndInvalidHashes(t *testing.T) {
	const legacy = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	cases := []struct {
		name, password, hash string
		want                 bool
	}{
		{"legacy password", "password", legacy, true},
		{"legacy uppercase", "password", strings.ToUpper(legacy), true},
		{"legacy wrong password", "wrong", legacy, false},
		{"empty hash", "password", "", false},
		{"invalid legacy", "password", strings.Repeat("z", 64), false},
		{"malformed argon2", "password", "$argon2id$v=19$m=0,t=2,p=1$bad$bad", false},
		{"unsupported version", "password", "$argon2id$v=16$m=19456,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$QkJCQkJCQkJCQkJCQkJCQg", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Verify(tc.password, tc.hash); got != tc.want {
				t.Errorf("Verify(%q, %q) = %t, want %t", tc.password, tc.hash, got, tc.want)
			}
		})
	}
}

// TestNeedsRehash checks each policy parameter and rejects malformed encodings.
func TestNeedsRehash(t *testing.T) {
	const salt = "MDEyMzQ1Njc4OWFiY2RlZg"
	const key = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"
	cases := []struct {
		name, hash string
		want       bool
	}{
		{"legacy", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", true},
		{"current", "$argon2id$v=19$m=19456,t=2,p=1$" + salt + "$" + key, false},
		{"version", "$argon2id$v=16$m=19456,t=2,p=1$" + salt + "$" + key, true},
		{"memory", "$argon2id$v=19$m=12288,t=2,p=1$" + salt + "$" + key, true},
		{"iterations", "$argon2id$v=19$m=19456,t=1,p=1$" + salt + "$" + key, true},
		{"parallelism", "$argon2id$v=19$m=19456,t=2,p=2$" + salt + "$" + key, true},
		{"key length", "$argon2id$v=19$m=19456,t=2,p=1$" + salt + "$QkJCQkJCQkJCQkJCQkJCQg", true},
		{"empty", "", false},
		{"malformed legacy", strings.Repeat("z", 64), false},
		{"malformed argon2", "$argon2id$v=19$m=0,t=2,p=1$" + salt + "$" + key, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NeedsRehash(tc.hash); got != tc.want {
				t.Errorf("NeedsRehash(%q) = %t, want %t", tc.hash, got, tc.want)
			}
		})
	}
}

// TestPasswordLength checks the Unicode character limit for hashing and verification.
func TestPasswordLength(t *testing.T) {
	password := strings.Repeat("é", 128)
	hash, err := Hash(password)
	if err != nil || !Verify(password, hash) {
		t.Fatalf("128-character password should hash and verify: error %v", err)
	}
	tooLong := password + "é"
	if _, err := Hash(tooLong); err == nil {
		t.Fatal("Hash accepted a 129-character password")
	}
	if Verify(tooLong, hash) {
		t.Fatal("Verify accepted a 129-character password")
	}
}
