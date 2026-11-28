package logging

import (
	"encoding/json"
	"fmt"

	"os"
	"path/filepath"
	"sync"
	"time"
)

type Logger struct {
	mutex sync.Mutex
	file  *os.File
	now   func() time.Time
}

func Open(filePath string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	file, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open application log: %w", err)
	}
	return &Logger{file: file, now: time.Now}, nil
}

func (logger *Logger) Close() error {
	return logger.file.Close()
}

// Event writes a structured event, redacting sensitive top-level fields.
// It returns an error if the record cannot be encoded or written.
func (logger *Logger) Event(eventName string, fields map[string]any) error {
	record := map[string]any{
		"timestamp": logger.now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"event":     eventName,
	}
	for key, value := range fields {
		switch key {
		case "sessionId", "resetToken", "resetLink", "secret", "adminNotes", "storagePath",
			"email", "shippingName", "shippingAddress", "shippingCity", "shippingRegion", "shippingPostalCode", "originalName":
			record[key] = "[REDACTED]"
		default:
			record[key] = value
		}
	}

	logger.mutex.Lock()
	defer logger.mutex.Unlock()
	if err := json.NewEncoder(logger.file).Encode(record); err != nil {
		return fmt.Errorf("write application log: %w", err)
	}
	return nil
}
