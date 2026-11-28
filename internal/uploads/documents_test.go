package uploads_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/bootdotdev/learn-web-security/internal/storage"
	"github.com/bootdotdev/learn-web-security/internal/uploads"
)

// TestStoreDocument checks document detection, encrypted storage, and round-trip reads.
func TestStoreDocument(t *testing.T) {
	keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, contents, contentType, extension string
	}{
		{"pdf", "%PDF-data", "application/pdf", ".pdf"},
		{"jpeg", "\xff\xd8\xffdata", "image/jpeg", ".jpg"},
		{"png", "\x89PNG\r\n\x1a\ndata", "image/png", ".png"},
		{"webp", "RIFF0000WEBPdata", "image/webp", ".webp"},
		{"empty", "", "", ""},
		{"truncated signature", "%PDF", "", ""},
		{"unsupported", "not a document", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "uploads")
			stored, valid, err := uploads.StoreDocument([]byte(tt.contents), directory, keyring)
			if err != nil || valid != (tt.contentType != "") {
				t.Fatalf("StoreDocument(%q) = (%+v, %t, %v), want valid %t and no error", tt.contents, stored, valid, err, tt.contentType != "")
			}
			if !valid {
				if stored != (uploads.StoredDocument{}) {
					t.Errorf("unsupported contents returned metadata %+v, want empty", stored)
				}
				if _, err := os.Stat(directory); !os.IsNotExist(err) {
					t.Errorf("unsupported contents: directory stat error = %v, want not exist", err)
				}
				return
			}
			if stored.ContentType != tt.contentType || filepath.Dir(stored.StoragePath) != directory || !strings.HasSuffix(stored.StoragePath, tt.extension+".enc") {
				t.Errorf("StoreDocument(%q) metadata = %+v, want type %q and path in %q with extension %q", tt.contents, stored, tt.contentType, directory, tt.extension)
			}
			name := strings.TrimSuffix(filepath.Base(stored.StoragePath), tt.extension+".enc")
			if _, err := uuid.Parse(name); err != nil {
				t.Errorf("storage name %q is not a UUID: %v", name, err)
			}
			ciphertext, err := os.ReadFile(stored.StoragePath)
			if err != nil || bytes.Contains(ciphertext, []byte(tt.contents)) {
				t.Errorf("stored contents for %q = %q, error = %v; want encrypted contents and no error", tt.contents, ciphertext, err)
			}
			info, err := os.Stat(stored.StoragePath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				t.Errorf("permissions for %q = %04o, want owner-only access", stored.StoragePath, info.Mode().Perm())
			}
			got, err := uploads.ReadDocument(stored.StoragePath, keyring)
			if err != nil || !bytes.Equal(got, []byte(tt.contents)) {
				t.Errorf("ReadDocument for %q = %q, error = %v; want original contents and no error", tt.contents, got, err)
			}
			again, _, err := uploads.StoreDocument([]byte(tt.contents), directory, keyring)
			if err != nil || again.StoragePath == stored.StoragePath {
				t.Errorf("second storage path = %q, error = %v; want a different path from %q", again.StoragePath, err, stored.StoragePath)
			}
		})
	}
}

// TestReadDocumentRejectsInvalidPayload ensures malformed stored data is not returned as plaintext.
func TestReadDocumentRejectsInvalidPayload(t *testing.T) {
	keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "invalid.pdf.enc")
	if err := os.WriteFile(path, []byte("%PDF-not-encrypted"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := uploads.ReadDocument(path, keyring)
	if err == nil || got != nil {
		t.Fatalf("ReadDocument(%q) = %q, %v; want nil contents and an error", path, got, err)
	}
}
