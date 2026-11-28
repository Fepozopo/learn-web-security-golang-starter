package orders

import (
	"strings"
	"testing"

	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// TestShippingDetailsEncryption verifies that complete details are protected and recoverable.
func TestShippingDetailsEncryption(t *testing.T) {
	keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, details := range []ShippingDetails{
		{Name: "Jane Doe", Address: "123 Main Street", City: "Springfield", Region: "California", PostalCode: "98765"},
		{},
	} {
		ciphertext, err := EncryptShippingDetails(details, keyring)
		if err != nil {
			t.Fatalf("EncryptShippingDetails(%+v): %v", details, err)
		}
		for _, value := range []string{details.Name, details.Address, details.City, details.Region, details.PostalCode} {
			if value != "" && strings.Contains(ciphertext, value) {
				t.Errorf("EncryptShippingDetails(%+v) exposed %q in %q", details, value, ciphertext)
			}
		}
		got, err := DecryptShippingDetails(ciphertext, keyring)
		if err != nil || got != details {
			t.Errorf("DecryptShippingDetails for %+v = %+v, %v; want original details", details, got, err)
		}
	}
}

// TestDecryptShippingDetailsRejectsInvalidPayloads verifies authenticated data has every required string field.
func TestDecryptShippingDetailsRejectsInvalidPayloads(t *testing.T) {
	keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, plaintext string }{
		{"empty", ""},
		{"invalid JSON", "{"},
		{"null", "null"},
		{"array", "[]"},
		{"missing name", `{"address":"a","city":"c","region":"r","postalCode":"p"}`},
		{"missing address", `{"name":"n","city":"c","region":"r","postalCode":"p"}`},
		{"missing city", `{"name":"n","address":"a","region":"r","postalCode":"p"}`},
		{"missing region", `{"name":"n","address":"a","city":"c","postalCode":"p"}`},
		{"missing postal code", `{"name":"n","address":"a","city":"c","region":"r"}`},
		{"null field", `{"name":null,"address":"a","city":"c","region":"r","postalCode":"p"}`},
		{"wrong type", `{"name":1,"address":"a","city":"c","region":"r","postalCode":"p"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ciphertext, err := keyring.Encrypt([]byte(tc.plaintext))
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecryptShippingDetails(ciphertext, keyring)
			if err == nil || got != (ShippingDetails{}) {
				t.Errorf("DecryptShippingDetails(%q) = %+v, %v; want zero details and error", tc.plaintext, got, err)
			}
		})
	}
	if got, err := DecryptShippingDetails("not a ciphertext", keyring); err == nil || got != (ShippingDetails{}) {
		t.Errorf("DecryptShippingDetails(invalid ciphertext) = %+v, %v; want zero details and error", got, err)
	}
	if got, err := EncryptShippingDetails(ShippingDetails{}, nil); err == nil || got != "" {
		t.Errorf("EncryptShippingDetails with nil keyring = %q, %v; want empty and error", got, err)
	}
	if got, err := DecryptShippingDetails("", nil); err == nil || got != (ShippingDetails{}) {
		t.Errorf("DecryptShippingDetails with nil keyring = %+v, %v; want zero details and error", got, err)
	}
}
