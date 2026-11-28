package pawpal

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestVerifyWebhook checks authentication and the decoded payload boundary.
func TestVerifyWebhook(t *testing.T) {
	tests := []struct {
		name, providedKey string
		payload           any
		want              WebhookVerification
	}{
		{"approved", "secret", map[string]any{"orderId": float64(1), "status": "approved"}, WebhookVerification{Outcome: WebhookApproved, OrderID: 1}},
		{"maximum safe integer", "secret", map[string]any{"orderId": float64(9007199254740991), "status": "approved"}, WebhookVerification{Outcome: WebhookApproved, OrderID: 9007199254740991}},
		{"wrong key", "secreu", map[string]any{"orderId": float64(1), "status": "approved"}, WebhookVerification{Outcome: WebhookUnauthorized}},
		{"missing key", "", nil, WebhookVerification{Outcome: WebhookUnauthorized}},
		{"nil payload", "secret", nil, WebhookVerification{Outcome: WebhookMalformed}},
		{"missing order", "secret", map[string]any{"status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"string order", "secret", map[string]any{"orderId": "1", "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"zero order", "secret", map[string]any{"orderId": float64(0), "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"negative order", "secret", map[string]any{"orderId": float64(-1), "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"fractional order", "secret", map[string]any{"orderId": 1.5, "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"unsafe order", "secret", map[string]any{"orderId": float64(9007199254740992), "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"not a number", "secret", map[string]any{"orderId": math.NaN(), "status": "approved"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"missing status", "secret", map[string]any{"orderId": float64(1)}, WebhookVerification{Outcome: WebhookMalformed}},
		{"declined", "secret", map[string]any{"orderId": float64(1), "status": "declined"}, WebhookVerification{Outcome: WebhookMalformed}},
		{"non-string status", "secret", map[string]any{"orderId": float64(1), "status": []any{}}, WebhookVerification{Outcome: WebhookMalformed}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := VerifyWebhook(tt.providedKey, "secret", tt.payload)
			if got != tt.want {
				t.Errorf("VerifyWebhook(%q, %q, %v) = %+v; want %+v", tt.providedKey, "secret", tt.payload, got, tt.want)
			}
		})
	}
}

// TestWebhookRejectsInvalidRequests verifies the handler passes the key and payload to verification.
func TestWebhookRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name, key, body string
		wantStatus      int
	}{
		{"missing key", "", `{"orderId":1,"status":"approved"}`, http.StatusUnauthorized},
		{"wrong key", "wrong", `{"orderId":1,"status":"approved"}`, http.StatusUnauthorized},
		{"valid key malformed payload", "secret", `{"orderId":1,"status":"declined"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/integrations/pawpal/webhook", strings.NewReader(tt.body))
			request.Header.Set("X-PawPal-Key", tt.key)
			response := httptest.NewRecorder()
			NewHandler(nil, nil, "secret").Webhook(response, request)
			if response.Code != tt.wantStatus {
				t.Errorf("Webhook(key %q, body %s) status = %d; want %d", tt.key, tt.body, response.Code, tt.wantStatus)
			}
		})
	}
}
