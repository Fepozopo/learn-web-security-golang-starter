package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/auth/mfa"
	"github.com/bootdotdev/learn-web-security/internal/auth/passwords"
	"github.com/bootdotdev/learn-web-security/internal/auth/sessions"
	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/templates"
)

// TestPasswordHashUpdateRejectsConcurrentChange ensures an upgrade cannot restore an old password.
func TestPasswordHashUpdateRejectsConcurrentChange(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	store := accounts.NewStore(db)
	user, err := store.CreateCustomer(ctx, "user@example.com", "Test User", "old hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE users SET password_hash = ? WHERE id = ?", "changed hash", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdatePasswordHash(ctx, user.ID, "old hash", "upgraded old hash"); err == nil {
		t.Fatal("updating a changed password hash unexpectedly succeeded")
	}
	stored, found, err := store.FindUserByID(ctx, user.ID)
	if err != nil || !found || stored.PasswordHash != "changed hash" {
		t.Fatalf("stored hash = %q, found = %t, error = %v; want changed hash", stored.PasswordHash, found, err)
	}
}

// TestPasswordRehashHandlers exercises persisted password upgrades and failure paths
// through login and MFA recovery using the real database-backed stores.
func TestPasswordRehashHandlers(t *testing.T) {
	const (
		email      = "user@example.com"
		password   = "password"
		legacyHash = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	)
	tests := []struct {
		name, endpoint, submittedPassword                  string
		currentHash, rejectUpdate, invalidBackup, loginMFA bool
		wantStatus                                         int
		wantLocation                                       string
		wantUpgrade, wantSession, wantTOTP                 bool
	}{
		{name: "login upgrades legacy", endpoint: "login", submittedPassword: password, wantStatus: http.StatusFound, wantLocation: "/account", wantUpgrade: true, wantSession: true},
		{name: "login upgrades before MFA challenge", endpoint: "login", submittedPassword: password, loginMFA: true, wantStatus: http.StatusFound, wantLocation: "/login/totp", wantUpgrade: true, wantTOTP: true},
		{name: "login preserves current hash", endpoint: "login", submittedPassword: password, currentHash: true, wantStatus: http.StatusFound, wantLocation: "/account", wantSession: true},
		{name: "login wrong password preserves legacy", endpoint: "login", submittedPassword: "wrong", wantStatus: http.StatusUnauthorized},
		{name: "login update failure preserves legacy", endpoint: "login", submittedPassword: password, rejectUpdate: true, wantStatus: http.StatusInternalServerError},
		{name: "recovery upgrades legacy", endpoint: "recovery", submittedPassword: password, wantStatus: http.StatusFound, wantLocation: "/account/totp", wantUpgrade: true, wantSession: true},
		{name: "recovery preserves current hash", endpoint: "recovery", submittedPassword: password, currentHash: true, wantStatus: http.StatusFound, wantLocation: "/account/totp", wantSession: true},
		{name: "recovery wrong password preserves legacy", endpoint: "recovery", submittedPassword: "wrong", wantStatus: http.StatusUnauthorized, wantTOTP: true},
		{name: "recovery update failure preserves legacy", endpoint: "recovery", submittedPassword: password, rejectUpdate: true, wantStatus: http.StatusInternalServerError, wantTOTP: true},
		{name: "recovery rejected backup still upgrades verified password", endpoint: "recovery", submittedPassword: password, invalidBackup: true, wantStatus: http.StatusUnauthorized, wantUpgrade: true, wantTOTP: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			db, err := database.Open(ctx, filepath.Join(dir, "test.db"))
			if err != nil {
				t.Fatalf("open database: %v", err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if err := database.Migrate(ctx, db); err != nil {
				t.Fatalf("migrate database: %v", err)
			}
			logger, err := logging.Open(filepath.Join(dir, "events.log"))
			if err != nil {
				t.Fatalf("open log: %v", err)
			}
			t.Cleanup(func() { _ = logger.Close() })
			renderer, err := templates.Load("../../web/templates")
			if err != nil {
				t.Fatalf("load templates: %v", err)
			}
			accountStore := accounts.NewStore(db)
			mfaStore := mfa.NewStore(db, nil)
			initialHash := legacyHash
			if tc.currentHash {
				initialHash, err = passwords.Hash(password)
				if err != nil {
					t.Fatalf("hash password: %v", err)
				}
			}
			user, err := accountStore.CreateCustomer(ctx, email, "Test User", initialHash)
			if err != nil {
				t.Fatalf("create user: %v", err)
			}
			var backupCode string
			if tc.endpoint == "recovery" || tc.loginMFA {
				if _, _, err := mfaStore.StartEnrollment(ctx, user.ID, email); err != nil {
					t.Fatalf("start MFA enrollment: %v", err)
				}
				codes, err := mfaStore.ConfirmEnrollment(ctx, user.ID)
				if err != nil || len(codes) == 0 {
					t.Fatalf("confirm MFA enrollment: codes = %d, error = %v", len(codes), err)
				}
				backupCode = codes[0]
			}
			if tc.rejectUpdate {
				// Abort the actual database update without disrupting subsequent reads.
				if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_password_update BEFORE UPDATE OF password_hash ON users BEGIN SELECT RAISE(ABORT, 'password update rejected'); END`); err != nil {
					t.Fatalf("create failing update trigger: %v", err)
				}
			}
			handler := newAuthHandler(accountStore, mfaStore, nil, renderer, logger, "https://example.com", 0)
			submittedCode := backupCode
			if tc.invalidBackup {
				submittedCode = "invalid"
			}
			form := url.Values{"email": {email}, "password": {tc.submittedPassword}, "returnTo": {"/account"}, "backupCode": {submittedCode}}
			request := httptest.NewRequest(http.MethodPost, "/"+tc.endpoint, strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := request.ParseForm(); err != nil {
				t.Fatalf("parse request form: %v", err)
			}
			response := httptest.NewRecorder()
			if tc.endpoint == "login" {
				handler.Login(response, request)
			} else {
				handler.RecoverMFA(response, request)
			}
			if response.Code != tc.wantStatus || response.Header().Get("Location") != tc.wantLocation {
				t.Errorf("%s: status = %d, location = %q; want %d, %q; body = %s", tc.name, response.Code, response.Header().Get("Location"), tc.wantStatus, tc.wantLocation, response.Body.String())
			}
			stored, found, err := accountStore.FindUserByID(ctx, user.ID)
			if err != nil || !found {
				t.Fatalf("find user %d: found = %t, error = %v", user.ID, found, err)
			}
			if tc.wantUpgrade {
				if stored.PasswordHash == initialHash || !strings.HasPrefix(stored.PasswordHash, "$argon2id$") || passwords.NeedsRehash(stored.PasswordHash) || !passwords.Verify(password, stored.PasswordHash) {
					t.Errorf("%s: stored hash %q is not an upgraded hash for the original password", tc.name, stored.PasswordHash)
				}
			} else if stored.PasswordHash != initialHash {
				t.Errorf("%s: stored hash = %q; want unchanged %q", tc.name, stored.PasswordHash, initialHash)
			}
			if stored.HasTOTP != tc.wantTOTP {
				t.Errorf("%s: MFA enabled = %t; want %t", tc.name, stored.HasTOTP, tc.wantTOTP)
			}
			var sessionToken, challengeToken string
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == sessions.CookieName {
					sessionToken = cookie.Value
				}
				if cookie.Name == totpLoginChallengeCookieName {
					challengeToken = cookie.Value
				}
			}
			current, sessionFound, err := accountStore.CurrentSession(ctx, sessionToken)
			if err != nil || sessionFound != tc.wantSession || (sessionFound && current.User.ID != user.ID) {
				t.Errorf("%s: session found = %t, user = %d, error = %v; want found = %t for user %d", tc.name, sessionFound, current.User.ID, err, tc.wantSession, user.ID)
			}
			if tc.loginMFA {
				challenge, found, err := mfaStore.Challenge(ctx, challengeToken)
				if err != nil || !found || challenge.UserID != user.ID {
					t.Errorf("%s: challenge found = %t, user = %d, error = %v; want user %d", tc.name, found, challenge.UserID, err, user.ID)
				}
			}
			if tc.endpoint == "recovery" && tc.wantTOTP {
				// A rejected attempt must not consume the valid backup code.
				consumed, err := mfaStore.ConsumeBackupCode(ctx, user.ID, backupCode)
				if err != nil || !consumed {
					t.Errorf("%s: valid backup code available = %t, error = %v; want available", tc.name, consumed, err)
				}
			}
		})
	}
}
