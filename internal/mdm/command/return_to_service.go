package command

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"
)

const returnToServiceReplyMarker = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>BrewMDMRedacted</key><array><string>return-to-service.reply</string></array></dict></plist>`

// returnToServiceTarget recognises RTS intent even if the stored body is an
// otherwise valid plain EraseDevice or the handoff is no longer deliverable.
// The materialiser owns handoff eligibility; a failed or expired handoff must
// never turn the queue entry into an ordinary erase.
func returnToServiceTarget(ctx context.Context, tx pgx.Tx, commandID pgtype.UUID, requestType string) (pgtype.UUID, error) {
	var target pgtype.UUID
	if requestType != "EraseDevice" {
		return target, nil
	}
	err := tx.QueryRow(ctx, `SELECT predecessor_enrolment_id FROM mdm_rts_successor_handoffs WHERE command_id=$1`, commandID).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, nil
	}
	return target, err
}

var errReturnToServiceDelivery = errors.New("return to service delivery preparation failed")

// materialiseReturnToService uses a savepoint because a refused delivery is
// parked and that park commits. A materialiser can have staged handoff or
// escrow changes before refusing or before the queue rejects its response.
// Commit those changes only with an exact RTS response, never with the park.
func materialiseReturnToService(ctx context.Context, tx pgx.Tx, materialiser SecretMaterialiser, delivery SecretDelivery, guard *adeReturnGuard) ([]byte, error) {
	preparation, err := tx.Begin(ctx)
	if err != nil {
		return nil, errReturnToServiceDelivery
	}
	defer func() { _ = preparation.Rollback(ctx) }()
	body, err := materialiser.Materialise(ctx, preparation, delivery)
	if err != nil || !isReturnToServiceErase(body, delivery.CommandUUID, guard) {
		clear(body)
		if rollbackErr := preparation.Rollback(ctx); rollbackErr != nil || err != nil && !errors.Is(err, ErrSecretUnavailable) {
			return nil, errReturnToServiceDelivery
		}
		return nil, ErrSecretUnavailable
	}
	if err := preparation.Commit(ctx); err != nil {
		clear(body)
		return nil, errReturnToServiceDelivery
	}
	return body, nil
}

// isReturnToServiceErase rejects a materialiser's empty, ordinary-erase or
// mismatched response. The queue never substitutes its stored erase payload.
func isReturnToServiceErase(body []byte, commandUUID string, guard *adeReturnGuard) bool {
	var message struct {
		CommandUUID string
		Command     struct {
			RequestType     string
			ReturnToService struct {
				Enabled               bool
				WiFiProfileData       []byte
				MDMProfileData        []byte
				BootstrapToken        []byte
				ShouldRetryEnrollment bool
			}
		}
	}
	err := plist.Unmarshal(body, &message)
	rts := message.Command.ReturnToService
	defer clear(rts.WiFiProfileData)
	defer clear(rts.MDMProfileData)
	defer clear(rts.BootstrapToken)
	if guard != nil {
		if sha256.Sum256(rts.WiFiProfileData) != guard.wifi || rts.BootstrapToken != nil || rts.ShouldRetryEnrollment {
			return false
		}
		if guard.profile == nil && rts.MDMProfileData != nil || guard.profile != nil && (len(rts.MDMProfileData) == 0 || sha256.Sum256(rts.MDMProfileData) != *guard.profile) {
			return false
		}
	}
	return err == nil && message.CommandUUID == commandUUID &&
		message.Command.RequestType == "EraseDevice" && rts.Enabled && len(rts.WiFiProfileData) != 0
}
