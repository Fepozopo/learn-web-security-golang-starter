package httpserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/auth/sessions"
	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// TestResourceLimits exercises configured limits through the application's public routes.
func TestResourceLimits(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(t.Context(), filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO users (id, email, display_name, role, password_hash) VALUES (1, 'user@example.com', 'User', 'customer', 'unused'), (2, 'support@example.com', 'Support', 'support', 'unused')`)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 55 {
		_, err = db.ExecContext(t.Context(), `INSERT INTO products (name, description, image_path, price_cents, cost_cents, inventory_count, is_active) VALUES (?, 'test', '/test.png', 100, 50, 1, 1)`, fmt.Sprintf("Probe %02d", i))
		if err != nil {
			t.Fatal(err)
		}
	}
	customer, err := accounts.NewStore(db).CreateSession(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	support, err := accounts.NewStore(db).CreateSession(t.Context(), 2)
	if err != nil {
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
	app, err := New(db, logger, Options{AppOrigin: "http://localhost:4000", MaxUploadBytes: 16, MaxRequestBodyBytes: 8, MaxPublicProductResults: 50, EncryptionKeyring: keyring, DataDirectory: dir, TemplateDirectory: filepath.Join("..", "..", "web", "templates"), PublicDirectory: filepath.Join("..", "..", "web", "public")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	for _, tc := range []struct {
		name, body string
		status     int
	}{{"at limit", "a=123456", http.StatusUnauthorized}, {"over limit", "a=1234567", http.StatusRequestEntityTooLarge}} {
		t.Run("form/"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/login", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://localhost:4000")
			rec := httptest.NewRecorder()
			app.Handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("body %q: status %d, want %d: %s", tc.body, rec.Code, tc.status, rec.Body.String())
			}
		})
	}
	for _, tc := range []struct{ name, path, field, token string }{{"document", "/account/tax-exemption/files", "document", customer.Token}, {"archive", "/support/tax-exemptions/import", "archive", support.Token}} {
		for _, test := range []struct {
			name   string
			fields []string
			size   int
			status int
		}{{"missing", nil, 0, 400}, {"duplicate", []string{tc.field, tc.field}, 1, 400}, {"other field", []string{tc.field, "other"}, 1, 400}, {"oversized", []string{tc.field}, 17, 413}} {
			t.Run(tc.name+"/"+test.name, func(t *testing.T) {
				var body bytes.Buffer
				writer := multipart.NewWriter(&body)
				for _, field := range test.fields {
					part, err := writer.CreateFormFile(field, "file.pdf")
					if err != nil {
						t.Fatal(err)
					}
					if _, err := part.Write(bytes.Repeat([]byte("x"), test.size)); err != nil {
						t.Fatal(err)
					}
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest("POST", tc.path, &body)
				req.Header.Set("Content-Type", writer.FormDataContentType())
				req.Header.Set("Origin", "http://localhost:4000")
				req.AddCookie(&http.Cookie{Name: sessions.CookieName, Value: tc.token})
				rec := httptest.NewRecorder()
				app.Handler.ServeHTTP(rec, req)
				if rec.Code != test.status {
					t.Errorf("fields %v size %d: status %d, want %d: %s", test.fields, test.size, rec.Code, test.status, rec.Body.String())
				}
			})
		}
	}
	for _, path := range []string{"/", "/search?q=Probe", "/api/products"} {
		t.Run("products/"+path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			app.Handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: status %d, want 200: %s", path, rec.Code, rec.Body.String())
			}
			count := bytes.Count(rec.Body.Bytes(), []byte(`<li class="product-card">`))
			if path == "/api/products" {
				var result struct {
					Products []json.RawMessage `json:"products"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				count = len(result.Products)
			}
			if count != 50 {
				t.Errorf("%s: got %d products, want 50", path, count)
			}
		})
	}
}
