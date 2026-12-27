package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// QueueManifestSync services automatic sync debt after the final manifest is
// stored. Coverage does not give settlement ownership of the command.
func QueueManifestSync(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, oweSync bool) error {
	return queueManifestSync(ctx, queries, enrolmentID, oweSync, false)
}

// An unsent personal sync can carry the current manifest duty. If it closes,
// transfer that duty to a system command in the same transaction. A pure
// manual sync has no successor. Coverage belongs to one enrolment generation.
func replaceClosedSync(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, enrolmentID, queueID pgtype.UUID) error {
	var owed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT FROM mdm_automatic_declarative_sync_coverage c
 JOIN mdm_enrolments e ON e.id=c.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=c.authentication_generation
 LEFT JOIN mdm_automatic_declarative_syncs s ON s.enrolment_id=e.id AND s.authentication_generation=c.authentication_generation
 WHERE c.enrolment_id=$1 AND c.queue_id=$2 AND (c.first_enable OR (s.queue_id=c.queue_id AND NOT s.observed)))`, enrolmentID, queueID).Scan(&owed); err != nil || !owed {
		return err
	}
	return queueManifestSync(ctx, queries, enrolmentID, true, true)
}

func queueManifestSync(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, oweSync, automaticOnly bool) error {
	if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, enrolmentID); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	pending, err := queries.GetMDMAutomaticDeclarativeSync(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !oweSync && (!pending.QueueID.Valid || pending.Observed) {
		return nil
	}
	target, err := validationtarget.Read(ctx, queries, fromPGUUID(enrolmentID))
	if err != nil {
		return err
	}
	if mdmschema.Validate(mdmschema.FamilyCommand, "DeclarativeManagement", target) != nil || mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeclarativeManagement", "Data", target) != nil {
		return nil
	}
	manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if err != nil {
		return err
	}
	// An ACK covers the token we sent, not a later manifest that the same
	// generation has not been told about. Keep the old command as evidence.
	if !oweSync && pending.QueueState == "acknowledged" && pending.DeclarationsToken == manifest.DeclarationsToken {
		// Close this duty now, rather than reviving it when a later, unrelated
		// evaluation changes the token without asking to send a sync.
		return queries.ObserveMDMAutomaticDeclarativeSync(ctx, enrolmentID)
	}
	var coverage pgtype.UUID
	if pending.AuthenticationGeneration.Valid {
		var trackedQueueID pgtype.UUID
		if !oweSync {
			trackedQueueID = pending.QueueID // Follow an already adopted command after delivery.
		}
		coverage, err = queries.FindMDMAutomaticDeclarativeSyncCoverage(ctx, mdmdb.FindMDMAutomaticDeclarativeSyncCoverageParams{
			EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, DeclarationsToken: manifest.DeclarationsToken, TrackedQueueID: trackedQueueID, AutomaticOnly: automaticOnly,
		})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if !coverage.Valid && !oweSync && pending.Unexpired && pending.DeclarationsToken == manifest.DeclarationsToken &&
		(pending.QueueState == "parked" || pending.QueueState == "failed") {
		return nil // Let the current command lifetime bound sweep retries.
	}
	if coverage.Valid && coverage == pending.QueueID && !pending.Observed {
		return nil
	}
	if pending.QueueID.Valid && pending.QueueID != coverage && pending.QueueState == "queued" {
		if err := queries.RemoveUnsentMDMAutomaticDeclarativeSync(ctx, mdmdb.RemoveUnsentMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration}); err != nil {
			return err
		}
	}
	if coverage.Valid {
		// This may be an earlier token's still-retryable NotNow command. Move
		// the debt pointer back without rewriting its command or result history.
		return queries.RecordMDMAutomaticDeclarativeSync(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: coverage, DeclarationsToken: manifest.DeclarationsToken})
	}
	now := time.Now().UTC()
	commandUUID := uuid.New()
	rawPayload, err := DeclarativeManagementCommand(commandUUID.String(), manifest.DeclarationsToken, now)
	if err != nil {
		return err
	}
	position, err := queries.NextMDMQueuePosition(ctx, enrolmentID)
	if err != nil {
		return err
	}
	commandID := pgconv.UUID(uuid.New())
	if err := queries.EnqueueMDMCommand(ctx, mdmdb.EnqueueMDMCommandParams{CommandID: commandID, CommandUuid: commandUUID.String(), RequestType: "DeclarativeManagement", RawPayload: rawPayload, ExpiresAt: pgconv.Timestamptz(now.Add(DefaultCommandTTL).UTC())}); err != nil {
		return err
	}
	queueID := pgconv.UUID(uuid.New())
	if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: queueID, EnrolmentID: enrolmentID, CommandID: commandID, QueuePosition: int64(position)}); err != nil {
		return err
	}
	if !pending.AuthenticationGeneration.Valid {
		return nil
	}
	if err := queries.RecordMDMAutomaticDeclarativeSyncCoverage(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncCoverageParams{
		EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: queueID, DeclarationsToken: manifest.DeclarationsToken, IsAutomatic: true,
	}); err != nil {
		return err
	}
	return queries.RecordMDMAutomaticDeclarativeSync(ctx, mdmdb.RecordMDMAutomaticDeclarativeSyncParams{EnrolmentID: enrolmentID, AuthenticationGeneration: pending.AuthenticationGeneration, QueueID: queueID, DeclarationsToken: manifest.DeclarationsToken})
}

// DeclarativeManagementCommand builds a sync for the current manifest.
func DeclarativeManagementCommand(commandUUID, declarationsToken string, timestamp time.Time) ([]byte, error) {
	_, err := canonicalid.Read(commandUUID)
	if err != nil || !ValidDeclarationsToken(declarationsToken) || timestamp.IsZero() {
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

// ValidDeclarationsToken checks the canonical token sent in a sync.
func ValidDeclarationsToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	return strings.Trim(value, "0123456789abcdef") == ""
}
