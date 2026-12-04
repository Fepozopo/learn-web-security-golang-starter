package httpserver

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// TestSecurityText verifies the public disclosure information and its rolling expiration.
func TestSecurityText(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(t.Context(), filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	logger, err := logging.Open(filepath.Join(dir, "test.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(db, logger, Options{
		AppOrigin: "http://localhost:4000", MaxUploadBytes: 1024, MaxRequestBodyBytes: 1024,
		EncryptionKeyring: keyring, DataDirectory: dir,
		TemplateDirectory: filepath.Join("..", "..", "web", "templates"),
		PublicDirectory:   filepath.Join("..", "..", "web", "public"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	before := time.Now().UTC().AddDate(0, 0, 180).Truncate(time.Second)
	response := httptest.NewRecorder()
	app.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	after := time.Now().UTC().AddDate(0, 0, 180).Truncate(time.Second)
	if response.Code != http.StatusOK {
		t.Fatalf("GET security.txt: status = %d, want %d; body = %q", response.Code, http.StatusOK, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "text/plain" {
		t.Errorf("GET security.txt: Content-Type = %q, want text/plain", got)
	}
	lines := strings.Split(response.Body.String(), "\n")
	if len(lines) != 4 || lines[0] != "Contact: mailto:security@bearlysecure.example" || lines[1] != "Policy: https://bearlysecure.example/security-policy" || !strings.HasPrefix(lines[2], "Expires: ") || lines[3] != "" {
		t.Fatalf("GET security.txt: body = %q, want Contact, Policy, and Expires fields", response.Body.String())
	}
	value := strings.TrimPrefix(lines[2], "Expires: ")
	expires, err := time.Parse(time.RFC3339, value)
	if err != nil || !strings.HasSuffix(value, "Z") {
		t.Fatalf("GET security.txt: expiration = %q, want UTC RFC 3339 timestamp (parse error: %v)", value, err)
	}
	if expires.Before(before) || expires.After(after) {
		t.Errorf("GET security.txt: expiration = %s, want between %s and %s", expires, before, after)
	}
}
