package httpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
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

// TestGlobalRateLimit verifies global and product quotas, proxy client selection, CORS, and route exemptions.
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
	for i := 0; i < 6; i++ {
		response := request(http.MethodGet, "/search", fmt.Sprintf("203.0.112.%d", i+1))
		wantStatus := http.StatusOK
		if i == 5 {
			wantStatus = http.StatusTooManyRequests
			if !strings.Contains(response.Body.String(), "Search Is Busy") || !strings.Contains(response.Body.String(), "Try again shortly.") || response.Header().Get("Retry-After") != "1" {
				t.Errorf("search request %d: headers = %v, body = %q; want busy page and Retry-After 1", i+1, response.Header(), response.Body.String())
			}
		}
		if response.Code != wantStatus || response.Header().Get("RateLimit-Limit") != "5" || response.Header().Get("RateLimit-Remaining") != strconv.Itoa(max(0, 4-i)) || response.Header().Get("RateLimit-Reset") == "" {
			t.Errorf("search request %d: status = %d, headers = %v; want status %d and search rate-limit headers", i+1, response.Code, response.Header(), wantStatus)
		}
	}
	for i := 0; i < 100; i++ {
		response := request(http.MethodGet, "/missing", "203.0.113.10")
		if response.Code != http.StatusNotFound {
			t.Fatalf("request %d: status = %d; want %d", i+1, response.Code, http.StatusNotFound)
		}
	}
	for i := 0; i < 30; i++ {
		response := request(http.MethodGet, "/api/products", "203.0.113.20")
		if response.Code != http.StatusOK || response.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("product request %d: status = %d, CORS = %q; want 200 and *", i+1, response.Code, response.Header().Get("Access-Control-Allow-Origin"))
		}
	}
	response := request(http.MethodGet, "/api/products", "198.51.100.1, 203.0.113.20")
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("limited product response is not JSON: %v; body = %q", err, response.Body.String())
	}
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Access-Control-Allow-Origin") != "*" || body["error"] != "Too many requests" {
		t.Errorf("limited product: status = %d, CORS = %q, error = %q; want 429, *, Too many requests", response.Code, response.Header().Get("Access-Control-Allow-Origin"), body["error"])
	}
	for _, tc := range []struct {
		method, path, forwarded string
		status                  int
	}{
		{http.MethodGet, "/api/products", "203.0.113.21", http.StatusOK},
		{http.MethodOptions, "/api/products", "203.0.113.20", http.StatusNoContent},
		{http.MethodHead, "/api/products", "203.0.113.20", http.StatusOK},
		{http.MethodGet, "/missing", "203.0.113.20", http.StatusNotFound},
	} {
		response := request(tc.method, tc.path, tc.forwarded)
		if response.Code != tc.status {
			t.Errorf("%s %s from %q: status = %d; want %d", tc.method, tc.path, tc.forwarded, response.Code, tc.status)
		}
	}
	for i := 0; i < 100; i++ {
		request(http.MethodGet, "/missing", "203.0.113.20")
	}
	response = request(http.MethodGet, "/api/products", "203.0.113.20")
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("globally limited product: status = %d, CORS = %q; want 429 and *", response.Code, response.Header().Get("Access-Control-Allow-Origin"))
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
		wantLimit := "50"
		if tc.path == "/health" || tc.path == "/styles.css" {
			wantLimit = ""
		}
		if got := response.Header().Get("X-In-Flight-Limit"); got != wantLimit {
			t.Errorf("%s %s: X-In-Flight-Limit = %q; want %q", tc.method, tc.path, got, wantLimit)
		}
	}
}

// TestAuthenticationRateLimits verifies source and normalized account quotas through the application routes.
func TestAuthenticationRateLimits(t *testing.T) {
	dir := t.TempDir()
	db, err := database.Open(t.Context(), filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, email, display_name, role, password_hash) VALUES (1, 'known@example.com', 'User', 'customer', 'unused')`); err != nil {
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
		AppOrigin: "https://example.com", TrustedProxyHops: 1, MaxUploadBytes: 1024, MaxRequestBodyBytes: 1024,
		EncryptionKeyring: keyring, DataDirectory: dir,
		TemplateDirectory: filepath.Join("..", "..", "web", "templates"), PublicDirectory: filepath.Join("..", "..", "web", "public"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	request := func(path, email, ip string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("X-Forwarded-For", "198.51.100.1, "+ip)
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		app.Handler.ServeHTTP(response, req)
		return response
	}
	for _, tc := range []struct {
		path    string
		limit   int
		allowed int
		baseIP  int
	}{
		{"/login", 5, http.StatusUnauthorized, 10},
		{"/password-reset", 3, http.StatusOK, 30},
	} {
		t.Run(tc.path+" account", func(t *testing.T) {
			var limited []*httptest.ResponseRecorder
			for index, email := range []string{"known@example.com", "unknown@example.com"} {
				for i := 0; i < tc.limit; i++ {
					response := request(tc.path, "  "+strings.ToUpper(email)+"  ", fmt.Sprintf("203.0.%d.%d", tc.baseIP+index, i+1))
					if response.Code != tc.allowed {
						t.Fatalf("%s attempt %d: status %d, want %d", email, i+1, response.Code, tc.allowed)
					}
				}
				limited = append(limited, request(tc.path, email, fmt.Sprintf("203.0.%d.100", tc.baseIP+index)))
			}
			for i, response := range limited {
				if response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), "Too Many Requests") || response.Header().Get("RateLimit-Limit") != strconv.Itoa(tc.limit) || response.Header().Get("RateLimit-Remaining") != "0" || response.Header().Get("Retry-After") == "" || response.Header().Get("RateLimit-Reset") == "" {
					t.Fatalf("limited account %d: status %d, headers %v, body %q", i, response.Code, response.Header(), response.Body.String())
				}
			}
			if limited[0].Body.String() != limited[1].Body.String() {
				t.Errorf("known and unknown account limit pages differ: %q vs %q", limited[0].Body.String(), limited[1].Body.String())
			}
		})
	}
	for _, tc := range []struct {
		path    string
		maximum int
		ip      string
	}{
		{"/login", 20, "203.0.50.1"}, {"/password-reset", 10, "203.0.51.1"},
	} {
		t.Run(tc.path+" source", func(t *testing.T) {
			for i := 0; i < tc.maximum; i++ {
				path := tc.path
				if path == "/login" && i%2 == 1 {
					path = "/login/totp"
				}
				response := request(path, fmt.Sprintf("source-%d@example.com", i), tc.ip)
				if response.Code == http.StatusTooManyRequests {
					t.Fatalf("attempt %d unexpectedly limited", i+1)
				}
			}
			response := request(tc.path, "fresh-"+tc.ip+"@example.com", tc.ip)
			if response.Code != http.StatusTooManyRequests || response.Header().Get("RateLimit-Limit") != strconv.Itoa(tc.maximum) || response.Header().Get("Retry-After") == "" || !strings.Contains(response.Body.String(), "Too Many Requests") {
				t.Fatalf("source limit: status %d, headers %v, body %q", response.Code, response.Header(), response.Body.String())
			}
			accountMaximum := 5
			if tc.path == "/password-reset" {
				accountMaximum = 3
			}
			for i := 0; i < accountMaximum; i++ {
				response = request(tc.path, "fresh-"+tc.ip+"@example.com", "203.0.52.1")
				if response.Code == http.StatusTooManyRequests {
					t.Fatalf("fresh account attempt %d unexpectedly limited", i+1)
				}
			}
		})
	}
}
