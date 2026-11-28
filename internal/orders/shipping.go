package orders

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bootdotdev/learn-web-security/internal/storage"
)

// ShippingDetails contains the recipient and address for an order.
type ShippingDetails struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	City       string `json:"city"`
	Region     string `json:"region"`
	PostalCode string `json:"postalCode"`
}

// serializedShippingDetails distinguishes absent or null fields from empty strings.
type serializedShippingDetails struct {
	Name       *string `json:"name"`
	Address    *string `json:"address"`
	City       *string `json:"city"`
	Region     *string `json:"region"`
	PostalCode *string `json:"postalCode"`
}

// EncryptShippingDetails serializes details and encrypts them with the active key.
func EncryptShippingDetails(details ShippingDetails, keyring *storage.Keyring) (string, error) {
	plaintext, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("serialize shipping details: %w", err)
	}
	encrypted, err := keyring.Encrypt(plaintext)
	if err != nil {
		return "", fmt.Errorf("encrypt shipping details: %w", err)
	}
	return encrypted, nil
}

// DecryptShippingDetails authenticates and parses the encrypted shipping details.
// It returns an error if decryption fails or any field is missing or malformed.
func DecryptShippingDetails(serialized string, keyring *storage.Keyring) (ShippingDetails, error) {
	plaintext, err := keyring.Decrypt(serialized)
	if err != nil {
		return ShippingDetails{}, fmt.Errorf("decrypt shipping details: %w", err)
	}
	var details serializedShippingDetails
	if err := json.Unmarshal(plaintext, &details); err != nil || details.Name == nil || details.Address == nil || details.City == nil || details.Region == nil || details.PostalCode == nil {
		return ShippingDetails{}, errors.New("invalid shipping details")
	}
	return ShippingDetails{
		Name:       *details.Name,
		Address:    *details.Address,
		City:       *details.City,
		Region:     *details.Region,
		PostalCode: *details.PostalCode,
	}, nil
}
