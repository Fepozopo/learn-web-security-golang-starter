package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/auth/sessions"
	"github.com/bootdotdev/learn-web-security/internal/database"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/orders"
)

// TestOrderOwnership verifies that only the owner can retrieve an order.
func TestOrderOwnership(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO users (id, email, display_name, role, password_hash) VALUES
		(1, 'owner@example.com', 'Owner', 'customer', 'unused'),
		(2, 'other@example.com', 'Other', 'customer', 'unused');
		INSERT INTO orders (id, user_id, status, total_cents) VALUES (10, 1, 'paid', 1234)`)
	if err != nil {
		t.Fatal(err)
	}
	accountStore := accounts.NewStore(db)
	owner, err := accountStore.CreateSession(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := accountStore.CreateSession(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(accountStore, orders.NewStore(db), nil, nil, nil, 0)
	for _, tc := range []struct {
		name, id, token string
		status          int
	}{
		{name: "owner", id: "10", token: owner.Token, status: http.StatusOK},
		{name: "other user", id: "10", token: other.Token, status: http.StatusNotFound},
		{name: "missing order", id: "999", token: owner.Token, status: http.StatusNotFound},
		{name: "invalid order", id: "invalid", token: owner.Token, status: http.StatusNotFound},
		{name: "unauthenticated", id: "10", status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/orders/"+tc.id, nil)
			req.SetPathValue("id", tc.id)
			if tc.token != "" {
				req.AddCookie(&http.Cookie{Name: sessions.CookieName, Value: tc.token})
			}
			response := httptest.NewRecorder()
			handler.Order(response, req)
			if response.Code != tc.status {
				t.Fatalf("order %q: status = %d, want %d; body = %s", tc.id, response.Code, tc.status, response.Body.String())
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("order %q: invalid JSON response: %v", tc.id, err)
			}
			if tc.status == http.StatusNotFound {
				if len(body) != 1 || string(body["error"]) != `"Order not found"` {
					t.Errorf("order %q: body = %s, want {\"error\":\"Order not found\"}", tc.id, response.Body.String())
				}
			} else if tc.status == http.StatusOK {
				var order struct{ ID int64 }
				if err := json.Unmarshal(body["order"], &order); err != nil || order.ID != 10 {
					t.Errorf("order %q: order = %s, want order ID 10 (error: %v)", tc.id, body["order"], err)
				}
				if string(body["items"]) != "[]" {
					t.Errorf("order %q: items = %s, want []", tc.id, body["items"])
				}
			}
		})
	}
}

// TestWarehouseOrdersAuthorization checks that only active keys with the required scope can list orders.
func TestWarehouseOrdersAuthorization(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, key := range []struct {
		raw, scope string
		revoked    any
	}{
		{raw: "valid-key", scope: "orders:read"},
		{raw: "wrong-scope", scope: "catalog:read"},
		{raw: "revoked-key", scope: "orders:read", revoked: "2020-01-01T00:00:00Z"},
	} {
		digest := sha256.Sum256([]byte(key.raw))
		if _, err := db.ExecContext(ctx, "INSERT INTO api_keys (name, key_hash, scope, revoked_at) VALUES (?, ?, ?, ?)", key.raw, hex.EncodeToString(digest[:]), key.scope, key.revoked); err != nil {
			t.Fatal(err)
		}
	}
	handler := NewHandler(nil, orders.NewStore(db), nil, NewStore(db), nil, 0)
	for _, tc := range []struct {
		name string
		key  string
		want int
	}{
		{name: "missing", want: http.StatusUnauthorized},
		{name: "invalid", key: "unknown", want: http.StatusUnauthorized},
		{name: "revoked", key: "revoked-key", want: http.StatusUnauthorized},
		{name: "wrong scope", key: "wrong-scope", want: http.StatusForbidden},
		{name: "valid", key: "valid-key", want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/integrations/warehouse/orders", nil)
			req.Header.Set("X-API-Key", tc.key)
			response := httptest.NewRecorder()
			handler.WarehouseOrders(response, req)
			if response.Code != tc.want {
				t.Fatalf("key %q: status = %d, want %d; body = %s", tc.key, response.Code, tc.want, response.Body.String())
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("key %q: invalid JSON response: %v", tc.key, err)
			}
			if tc.want != http.StatusOK {
				var message string
				if err := json.Unmarshal(body["error"], &message); err != nil || message == "" {
					t.Errorf("key %q: error = %s, want a nonempty JSON error message", tc.key, body["error"])
				}
			} else if string(body["orders"]) != "[]" {
				t.Errorf("key %q: orders = %s, want []", tc.key, body["orders"])
			}
		})
	}
	var rejectedUsage int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_key_usage JOIN api_keys ON api_keys.id = api_key_usage.api_key_id WHERE api_keys.name IN ('wrong-scope', 'revoked-key')`).Scan(&rejectedUsage); err != nil {
		t.Fatal(err)
	}
	if rejectedUsage != 0 {
		t.Errorf("rejected keys created %d usage records, want 0", rejectedUsage)
	}
}

// TestWarehouseOrdersQuotaError verifies quota storage failures stop the request with an internal error.
func TestWarehouseOrdersQuotaError(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("warehouse-key"))
	if _, err := db.ExecContext(ctx, `INSERT INTO api_keys (name, key_hash, scope) VALUES (?, ?, ?); DROP TABLE api_key_usage`, "warehouse", hex.EncodeToString(digest[:]), "orders:read"); err != nil {
		t.Fatal(err)
	}
	logger, err := logging.Open(filepath.Join(t.TempDir(), "app.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	handler := NewHandler(nil, nil, nil, NewStore(db), logger, 0)
	req := httptest.NewRequest(http.MethodGet, "/api/integrations/warehouse/orders", nil)
	req.Header.Set("X-API-Key", "warehouse-key")
	response := httptest.NewRecorder()
	handler.WarehouseOrders(response, req)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("quota storage failure: status = %d, want %d; body = %s", response.Code, http.StatusInternalServerError, response.Body.String())
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body["error"]) == 0 || len(body["orders"]) != 0 {
		t.Errorf("quota storage failure: body = %s, want JSON error without orders (unmarshal error: %v)", response.Body.String(), err)
	}
}

// TestWarehouseOrdersDailyQuota verifies quota responses and renewal at midnight UTC.
func TestWarehouseOrdersDailyQuota(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("warehouse-key"))
	if _, err := db.ExecContext(ctx, `INSERT INTO api_keys (name, key_hash, scope) VALUES (?, ?, ?)`, "warehouse", hex.EncodeToString(digest[:]), "orders:read"); err != nil {
		t.Fatal(err)
	}
	store := NewStore(db)
	now := time.Date(2026, 1, 2, 23, 59, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	handler := NewHandler(nil, orders.NewStore(db), nil, store, nil, 0)
	for _, tc := range []struct {
		name                    string
		status, used, remaining int
		reset, retry            string
	}{
		{"first", http.StatusOK, 1, 4, "2026-01-03T00:00:00.000Z", ""},
		{"second", http.StatusOK, 2, 3, "2026-01-03T00:00:00.000Z", ""},
		{"third", http.StatusOK, 3, 2, "2026-01-03T00:00:00.000Z", ""},
		{"fourth", http.StatusOK, 4, 1, "2026-01-03T00:00:00.000Z", ""},
		{"last allowed", http.StatusOK, 5, 0, "2026-01-03T00:00:00.000Z", ""},
		{"exhausted", http.StatusTooManyRequests, 5, 0, "2026-01-03T00:00:00.000Z", "60"},
		{"next day", http.StatusOK, 1, 4, "2026-01-04T00:00:00.000Z", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "next day" {
				now = time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/integrations/warehouse/orders", nil)
			req.Header.Set("X-API-Key", "warehouse-key")
			response := httptest.NewRecorder()
			handler.WarehouseOrders(response, req)
			if response.Code != tc.status {
				t.Fatalf("%s: status = %d, want %d; body = %s", tc.name, response.Code, tc.status, response.Body.String())
			}
			for name, want := range map[string]string{"X-Quota-Limit": "5", "X-Quota-Remaining": strconv.Itoa(tc.remaining), "X-Quota-Reset": tc.reset, "Retry-After": tc.retry} {
				if got := response.Header().Get(name); got != want {
					t.Errorf("%s: header %s = %q, want %q", tc.name, name, got, want)
				}
			}
			var body struct {
				Orders   json.RawMessage `json:"orders"`
				Quota    QuotaResponse   `json:"quota"`
				Error    string          `json:"error"`
				Used     int64           `json:"used"`
				Limit    int64           `json:"limit"`
				ResetsAt string          `json:"resets_at"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("%s: invalid JSON: %v", tc.name, err)
			}
			if tc.status == http.StatusOK {
				want := QuotaResponse{Used: int64(tc.used), Limit: 5, Remaining: int64(tc.remaining), ResetsAt: tc.reset}
				if body.Quota != want || string(body.Orders) != "[]" {
					t.Errorf("%s: quota = %+v, orders = %s; want %+v and []", tc.name, body.Quota, body.Orders, want)
				}
			} else if body.Error != "Daily API-key quota exhausted" || body.Used != 5 || body.Limit != 5 || body.ResetsAt != tc.reset || body.Orders != nil {
				t.Errorf("%s: exhausted response = %s, want quota error without orders", tc.name, response.Body.String())
			}
		})
	}
}
