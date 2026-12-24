package declarative

import (
	"time"

	"github.com/google/uuid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

func declarativeManagementCommand(commandUUID, declarationsToken string, timestamp time.Time) ([]byte, error) {
	return mdmcommand.DeclarativeManagementCommand(commandUUID, declarationsToken, timestamp)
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

func validOperatorToken(value string) bool { return mdmcommand.ValidDeclarationsToken(value) }
