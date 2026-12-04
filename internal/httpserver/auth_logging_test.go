package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// TestAuthenticationEventCorrelation verifies request IDs and proxy-aware event fields through public routes.
func TestAuthenticationEventCorrelation(t *testing.T) {
	for _, proxy := range []struct {
		hops   int
		source string
	}{{0, "192.0.2.10"}, {1, "198.51.100.7"}} {
		t.Run(proxy.source, func(t *testing.T) {
			dir := t.TempDir()
			db, err := database.Open(t.Context(), filepath.Join(dir, "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if err := database.Migrate(t.Context(), db); err != nil {
				t.Fatal(err)
			}
			user, err := accounts.NewStore(db).CreateCustomer(t.Context(), "user@example.com", "User", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")
			if err != nil {
				t.Fatal(err)
			}
			logPath := filepath.Join(dir, "events.log")
			logger, err := logging.Open(logPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = logger.Close() })
			keyring, err := storage.NewKeyring("v1", map[string][32]byte{"v1": {1}})
			if err != nil {
				t.Fatal(err)
			}
			app, err := New(db, logger, Options{AppOrigin: "https://example.com", TrustedProxyHops: proxy.hops, MaxUploadBytes: 1024, MaxRequestBodyBytes: 1024, EncryptionKeyring: keyring, DataDirectory: dir, TemplateDirectory: "../../web/templates", PublicDirectory: "../../web/public"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = app.Close() })

			tests := []struct {
				name, path, email, password, event, outcome string
				status                                      int
				userID                                      any
			}{
				{"failed login", "/login", "missing@example.com", "wrong", "login_attempt", "failure", http.StatusUnauthorized, nil},
				{"successful login", "/login", "user@example.com", "password", "login_attempt", "success", http.StatusFound, float64(user.ID)},
				{"unknown reset", "/password-reset", "missing@example.com", "", "password_reset_request", "failure", http.StatusOK, nil},
				{"known reset", "/password-reset", "user@example.com", "", "password_reset_request", "success", http.StatusOK, float64(user.ID)},
			}
			seen := map[string]bool{}
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					form := url.Values{"email": {tc.email}, "password": {tc.password}}
					req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(form.Encode()))
					req.RemoteAddr = "192.0.2.10:1234"
					req.Header.Set("Origin", "https://example.com")
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("X-Forwarded-For", "203.0.113.4, 198.51.100.7")
					req.Header.Set("X-Request-ID", "client-controlled")
					response := httptest.NewRecorder()
					app.Handler.ServeHTTP(response, req)
					id := response.Header().Get("X-Request-ID")
					parsed, err := uuid.Parse(id)
					if err != nil || parsed == uuid.Nil() || id == "client-controlled" || seen[id] {
						t.Fatalf("request ID = %q, parse error = %v; want fresh server UUID", id, err)
					}
					seen[id] = true
					if response.Code != tc.status {
						t.Fatalf("%s: status = %d; want %d", tc.name, response.Code, tc.status)
					}
					data, err := os.ReadFile(logPath)
					if err != nil {
						t.Fatal(err)
					}
					lines := strings.Split(strings.TrimSpace(string(data)), "\n")
					var event map[string]any
					if err := json.Unmarshal([]byte(lines[len(lines)-1]), &event); err != nil {
						t.Fatal(err)
					}
					if event["event"] != tc.event || event["requestId"] != id || event["sourceIp"] != proxy.source || event["userId"] != tc.userID || event["outcome"] != tc.outcome || event["success"] != (tc.outcome == "success") {
						t.Errorf("%s: event = %#v; want event %q requestId %q sourceIp %q userId %v outcome %q", tc.name, event, tc.event, id, proxy.source, tc.userID, tc.outcome)
					}
					if _, ok := event["userId"]; !ok {
						t.Errorf("%s: userId missing from event %#v", tc.name, event)
					}
				})
			}
			// The earlier successful login must not contribute to the failed-login threshold.
			for _, tc := range []struct {
				path, email, password, signal string
				userID                        any
				window                        float64
			}{
				{"/login", "user@example.com", "wrong", "", nil, 0},
				{"/login", "user@example.com", "wrong", "failed_logins", float64(user.ID), 300},
				{"/password-reset", "missing@example.com", "", "password_reset_requests", nil, 600},
			} {
				form := url.Values{"email": {tc.email}, "password": {tc.password}}
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(form.Encode()))
				req.RemoteAddr = "192.0.2.10:1234"
				req.Header.Set("Origin", "https://example.com")
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Forwarded-For", "203.0.113.4, 198.51.100.7")
				before, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				app.Handler.ServeHTTP(response, req)
				data, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				var alerts []map[string]any
				for _, line := range strings.Split(strings.TrimSpace(string(data[len(before):])), "\n") {
					var entry map[string]any
					if err := json.Unmarshal([]byte(line), &entry); err != nil {
						t.Fatal(err)
					}
					if entry["event"] == "security_alert" {
						alerts = append(alerts, entry)
					}
				}
				if tc.signal == "" {
					if len(alerts) != 0 {
						t.Errorf("%s: alerts = %#v; want none before threshold", tc.path, alerts)
					}
					continue
				}
				if len(alerts) != 1 {
					t.Fatalf("%s: alerts = %#v; want one %s alert", tc.path, alerts, tc.signal)
				}
				alert := alerts[0]
				if alert["signal"] != tc.signal || alert["requestId"] != response.Header().Get("X-Request-ID") || alert["sourceIp"] != proxy.source || alert["userId"] != tc.userID || alert["threshold"] != float64(3) || alert["windowSeconds"] != tc.window || alert["outcome"] != "threshold_crossed" {
					t.Errorf("%s: alert = %#v; want signal %q, source %q, user %v, threshold 3, window %v and matching request ID", tc.path, alert, tc.signal, proxy.source, tc.userID, tc.window)
				}
			}
			for _, tc := range []struct {
				method, path string
				status       int
			}{{http.MethodGet, "/health", http.StatusOK}, {http.MethodPost, "/login", http.StatusForbidden}, {http.MethodGet, "/missing", http.StatusNotFound}} {
				response := httptest.NewRecorder()
				app.Handler.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
				id := response.Header().Get("X-Request-ID")
				if _, err := uuid.Parse(id); err != nil || seen[id] || response.Code != tc.status {
					t.Errorf("%s %s: status = %d, request ID = %q, error = %v; want status %d and fresh UUID", tc.method, tc.path, response.Code, id, err, tc.status)
				}
				seen[id] = true
			}
		})
	}
}
