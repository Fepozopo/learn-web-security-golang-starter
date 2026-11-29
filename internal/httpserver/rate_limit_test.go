package httpserver

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// TestFixedWindowRateLimiter verifies the request boundary, rejection, and window reset.
func TestFixedWindowRateLimiter(t *testing.T) {
	now := time.Unix(1700000000, 0)
	calls := 0
	handler := fixedWindowRateLimiter(rateLimitOptions{
		window: time.Minute, maximum: 1, now: func() time.Time { return now },
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name      string
		advance   time.Duration
		status    int
		remaining string
		retry     string
		calls     int
	}{
		{name: "allowed", status: http.StatusNoContent, remaining: "0", calls: 1},
		{name: "rejected", status: http.StatusTooManyRequests, remaining: "0", retry: "60", calls: 1},
		{name: "reset", advance: time.Minute, status: http.StatusNoContent, remaining: "0", calls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now = now.Add(tc.advance)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			if response.Code != tc.status || calls != tc.calls {
				t.Errorf("status = %d, calls = %d; want status %d, calls %d", response.Code, calls, tc.status, tc.calls)
			}
			for header, want := range map[string]string{"RateLimit-Limit": "1", "RateLimit-Remaining": tc.remaining, "Retry-After": tc.retry} {
				if got := response.Header().Get(header); got != want {
					t.Errorf("%s = %q; want %q", header, got, want)
				}
			}
		})
	}
}

// TestGlobalRateLimit verifies shared dynamic quotas, proxy client selection, and health exemption.
func TestGlobalRateLimit(t *testing.T) {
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
		AppOrigin: "http://localhost:4000", TrustedProxyHops: 1, MaxUploadBytes: 1024, MaxRequestBodyBytes: 1024,
		EncryptionKeyring: keyring, DataDirectory: dir,
		TemplateDirectory: filepath.Join("..", "..", "web", "templates"),
		PublicDirectory:   filepath.Join("..", "..", "web", "public"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })

	request := func(method, path, forwarded string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("X-Forwarded-For", forwarded)
		response := httptest.NewRecorder()
		app.Handler.ServeHTTP(response, req)
		return response
	}
	for i := 0; i < 100; i++ {
		response := request(http.MethodGet, "/missing", "203.0.113.10")
		if response.Code != http.StatusNotFound {
			t.Fatalf("request %d: status = %d; want %d", i+1, response.Code, http.StatusNotFound)
		}
	}
	for _, tc := range []struct {
		method, path, forwarded string
		status                  int
	}{
		{http.MethodGet, "/login", "198.51.100.2, 203.0.113.10", http.StatusTooManyRequests},
		{http.MethodPost, "/integrations/pawpal/webhook", "203.0.113.10", http.StatusTooManyRequests},
		{http.MethodGet, "/health", "203.0.113.10", http.StatusOK},
		{http.MethodGet, "/styles.css", "203.0.113.10", http.StatusOK},
		{http.MethodGet, "/missing", "203.0.113.11", http.StatusNotFound},
	} {
		response := request(tc.method, tc.path, tc.forwarded)
		if response.Code != tc.status {
			t.Errorf("%s %s from %q: status = %d; want %d", tc.method, tc.path, tc.forwarded, response.Code, tc.status)
		}
	}
}
