package httpserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/auth/mfa"
	"github.com/bootdotdev/learn-web-security/internal/auth/sessions"
	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/templates"
)

// TestSignupBotPolicy verifies that only allowed signups create accounts and sessions.
func TestSignupBotPolicy(t *testing.T) {
	const email = "signup@example.com"
	for _, tc := range []struct {
		name, userAgent, honeypot string
		status                    int
		created                   bool
	}{
		{name: "allowed", userAgent: "Mozilla/5.0", status: http.StatusFound, created: true},
		{name: "challenged", userAgent: "HeadlessChrome", status: http.StatusForbidden},
		{name: "blocked honeypot", userAgent: "Mozilla/5.0", honeypot: "example.com", status: http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := database.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if err := database.Migrate(t.Context(), db); err != nil {
				t.Fatal(err)
			}
			renderer, err := templates.Load("../../web/templates")
			if err != nil {
				t.Fatal(err)
			}
			store := accounts.NewStore(db)
			handler := newAuthHandler(store, mfa.NewStore(db, nil), nil, renderer, nil, "", 0)
			form := url.Values{"email": {email}, "displayName": {"Test User"}, "password": {"password123"}, "companyWebsite": {tc.honeypot}}
			req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", tc.userAgent)
			req.Header.Set("Accept-Language", "en")
			req.Header.Set("Accept", "text/html")
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			handler.Signup(rec, req)
			if rec.Code != tc.status {
				t.Errorf("%s: status = %d, want %d; body = %s", tc.name, rec.Code, tc.status, rec.Body.String())
			}
			_, found, err := store.FindUserByEmail(t.Context(), email)
			if err != nil || found != tc.created {
				t.Errorf("%s: account found = %t, error = %v; want found = %t", tc.name, found, err, tc.created)
			}
			var sessionCookie bool
			for _, cookie := range rec.Result().Cookies() {
				if cookie.Name == sessions.CookieName && cookie.Value != "" {
					sessionCookie = true
				}
			}
			if sessionCookie != tc.created {
				t.Errorf("%s: session cookie present = %t, want %t", tc.name, sessionCookie, tc.created)
			}
		})
	}
}
