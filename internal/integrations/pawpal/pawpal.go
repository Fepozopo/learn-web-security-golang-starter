package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

// VerifyWebhook authenticates the provided key and validates the decoded PawPal
// payload, returning an approval with its order ID only for valid payments.
func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}

	const maxSafeInteger = 1<<53 - 1
	payloadRecord, _ := payload.(map[string]any)
	orderID, ok := payloadRecord["orderId"].(float64)
	if !ok || !(orderID > 0 && orderID <= maxSafeInteger && math.Trunc(orderID) == orderID) || payloadRecord["status"] != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}
