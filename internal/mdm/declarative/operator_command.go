package declarative

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func declarativeManagementCommand(commandUUID, declarationsToken string, timestamp time.Time) ([]byte, error) {
	_, err := canonicalid.Read(commandUUID)
	if err != nil || !validOperatorToken(declarationsToken) || timestamp.IsZero() {
		return nil, errors.New("declarative management command inputs are invalid")
	}
	inner, err := json.Marshal(struct {
		SyncTokens struct {
			DeclarationsToken string `json:"DeclarationsToken"`
			Timestamp         string `json:"Timestamp"`
		} `json:"SyncTokens"`
	}{SyncTokens: struct {
		DeclarationsToken string `json:"DeclarationsToken"`
		Timestamp         string `json:"Timestamp"`
	}{DeclarationsToken: declarationsToken, Timestamp: timestamp.UTC().Format(time.RFC3339)}})
	if err != nil {
		return nil, fmt.Errorf("encode declarative management sync tokens: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(inner)
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>` + commandUUID + `</string><key>Command</key><dict><key>RequestType</key><string>DeclarativeManagement</string><key>Data</key><data>` + encoded + `</data></dict></dict></plist>`), nil
}

// DeclarativeManagementCommand builds the generated-legal explicit sync used
// by the profile router after its manifest mutation.
func DeclarativeManagementCommand(commandUUID, declarationsToken string, timestamp time.Time) ([]byte, error) {
	return declarativeManagementCommand(commandUUID, declarationsToken, timestamp)
}

// declarativeManagementCommandPayload is the fixed-vector adapter used by
// package tests. The service passes canonical UUID text and handles the
// returned error; this helper is intentionally closed and cannot accept XML
// fragments through either substitution.
func declarativeManagementCommandPayload(command uuid.UUID, declarationsToken string, timestamp time.Time) []byte {
	payload, err := declarativeManagementCommand(command.String(), declarationsToken, timestamp)
	if err != nil {
		return nil
	}
	return payload
}

func validOperatorToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	return strings.Trim(value, "0123456789abcdef") == ""
}
