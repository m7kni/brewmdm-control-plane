package command

import (
	"bytes"
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// closedSealedRequest is deliberately not a command admission or producer
// registry. These primitives confer no operation, target or delivery authority.
func closedSealedRequest(requestType string) bool {
	switch requestType {
	case "SetRecoveryLock", "VerifyRecoveryLock", "ActivationLockBypassCode", "AccountConfiguration", "SetAutoAdminPassword":
		return true
	default:
		return false
	}
}

func sealedPlaceholder(requestType string) []byte { return []byte("BREWMDM-SEALED:" + requestType) }

// The existing bypass-code fetch has no input secret. Preserve exactly that
// producer's canonical envelope, not a permissive XML/key blacklist.
func secretFreeActivationLockRequest(commandUUID string) []byte {
	if !canonicalid.Valid(commandUUID) {
		return nil
	}
	raw, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": activationLockBypassCodeKey}})
	return raw
}

func validClosedQueuedPayload(c QueueCommand) bool {
	if !closedSealedRequest(c.RequestType) {
		return true
	}
	return bytes.Equal(c.Raw, sealedPlaceholder(c.RequestType)) || c.RequestType == activationLockBypassCodeKey && bytes.Equal(c.Raw, secretFreeActivationLockRequest(c.UUID))
}

// SealedCommand contains only ciphertext and value-free queue metadata. It has
// no reveal/materialise method. Prepare in an existing operation-local envelope
// scope, then Write in the caller's target transaction. No runtime wires this
// closed writer to an endpoint or command producer.
type SealedCommand struct {
	command            QueueCommand
	commandID, queueID uuid.UUID
	sealed             brewcrypto.SealedEndpointSecret
}

func PrepareSealedCommand(ctx context.Context, scope *txentry.EnvelopeScope, cipher *brewcrypto.TxCipher, c QueueCommand) (*SealedCommand, error) {
	if cipher == nil || scope == nil || !closedSealedRequest(c.RequestType) || c.EnrolmentID == uuid.Nil || c.ExpiresAt.IsZero() || len(c.Raw) == 0 || len(c.Raw) > maximumResultsBytes {
		return nil, ErrInvalidCommand
	}
	_, err := canonicalid.Read(c.UUID)
	if err != nil {
		return nil, ErrInvalidCommand
	}
	parsed, encoded, err := parseResultPlist(c.Raw)
	if err != nil || encoded {
		return nil, ErrInvalidCommand
	}
	envelope, ok := parsed["Command"].(map[string]any)
	if !ok || envelope["RequestType"] != c.RequestType || parsed["CommandUUID"] != c.UUID {
		return nil, ErrInvalidCommand
	}
	queueID := uuid.New()
	sealed, err := cipher.SealMDMEscrow(ctx, scope, queueID.String(), c.Raw)
	if err != nil {
		return nil, ErrSecretUnavailable
	}
	c.Raw = sealedPlaceholder(c.RequestType)
	return &SealedCommand{command: c, commandID: uuid.New(), queueID: queueID, sealed: sealed}, nil
}

// Write never commits. A caller must roll back on error, as with all queue
// writes; command, queue entry and ciphertext become durable atomically.
func (s *SealedCommand) Write(ctx context.Context, tx pgx.Tx, origin commandorigin.Origin) error {
	if s == nil || tx == nil {
		return ErrInvalidCommand
	}
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{s.command.EnrolmentID}}); err != nil {
		return err
	}
	if _, err := lockActiveLifecycleEnrolment(ctx, tx, s.command.EnrolmentID); err != nil {
		return err
	}
	if err := userenrollment.RefuseCommand(ctx, tx, s.command.EnrolmentID, s.command.RequestType); err != nil {
		return err
	}
	queries := mdmdb.New(nil).WithTx(tx)
	if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, pgconv.UUID(s.command.EnrolmentID)); err != nil {
		return err
	}
	position, err := queries.NextMDMQueuePosition(ctx, pgconv.UUID(s.command.EnrolmentID))
	if err != nil {
		return err
	}
	if err = commandorigin.Insert(ctx, tx, origin, s.commandID, s.command.UUID, s.command.RequestType, s.command.Raw, s.command.ExpiresAt); err != nil {
		return err
	}
	if err = queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgconv.UUID(s.queueID), CommandID: pgconv.UUID(s.commandID), EnrolmentID: pgconv.UUID(s.command.EnrolmentID), QueuePosition: int64(position)}); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6,$7)`, s.queueID, s.commandID, s.sealed.DEKGeneration, s.sealed.AADVersion, s.sealed.Nonce, s.sealed.Ciphertext, s.sealed.Tag)
	return err
}

// RedactAndExtractSealedResult returns the durable marker for a sealed command's
// reply and a bounded, canonical in-memory copy of that reply. The caller must
// clear the copy and never log, audit or persist it. Activation Lock extraction
// and escrow own the bypass-code field.
// Durable history is digest-only: even an unknown field or error description
// can echo credentials, so a key blacklist cannot secure these command replies.
func RedactAndExtractSealedResult(raw []byte, requestType string) ([]byte, []byte) {
	if !closedSealedRequest(requestType) {
		return RedactResult(raw), nil
	}
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return unparseableResult(raw), nil
	}
	parsed, encoded, err := parseResultPlist(raw)
	if err != nil || encoded {
		return unparseableResult(raw), nil
	}
	extracted, err := plist.Marshal(parsed)
	if err != nil {
		return unparseableResult(raw), nil
	}
	marker := unparseableResult(raw)
	// Preserve the existing Activation Lock redaction marker for its readers.
	var safe map[string]any
	_ = plist.Unmarshal(marker, &safe)
	codes := []string{"sealed-command.reply"}
	if requestType == activationLockBypassCodeKey {
		codes = append(codes, "activation-lock.bypass-code")
	}
	safe["BrewMDMRedacted"] = codes
	marker, _ = plist.Marshal(safe)
	return marker, extracted
}
