package localadmin

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
)

// openVersion is the pending custody row a selected command was queued for.
type openVersion struct {
	id, enrolment uuid.UUID
	channel       string
	generation    pgtype.UUID
	operation     string
	account       Account
	guid          pgtype.Text
}

// Materialise builds AccountConfiguration or SetAutoAdminPassword inside the
// selecting transaction from the custody version the command was queued for.
// The version must still be pending, belong to this enrolment and to the
// device's current Authenticate generation. Any refusal, including a password
// that does not open, is mdmcommand.ErrSecretUnavailable and parks the entry:
// the device is never sent a placeholder. The password hash is derived here,
// under a fresh salt, and goes only into the authenticated response.
func (s *Service) Materialise(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	if s == nil || s.custody == nil || tx == nil || d.EnrolmentID == uuid.Nil || d.CommandID == uuid.Nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	commandUUID, err := canonicalid.Read(d.CommandUUID)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var operation string
	switch d.RequestType {
	case commandAccountConfiguration:
		operation = OperationCreate
	case commandSetAutoAdminPassword:
		operation = OperationRotate
	default:
		return nil, mdmcommand.ErrSecretUnavailable
	}
	command := map[string]any{"RequestType": d.RequestType}
	if operation == OperationCreate {
		only, err := applyPrimaryAccount(ctx, tx, d, command)
		if err != nil {
			return nil, err
		}
		if only {
			return plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": command})
		}
	}
	var v openVersion
	var full pgtype.Text
	err = tx.QueryRow(ctx, `SELECT id, enrolment_id, device_channel_id, authentication_generation, operation, admin_short_name, admin_full_name, admin_hidden, primary_account, account_guid
FROM mdm_ade_local_admin_custody WHERE command_id=$1 AND state='pending' AND operation=$2 FOR SHARE`, d.CommandID, operation).Scan(
		&v.id, &v.enrolment, &v.channel, &v.generation, &v.operation, &v.account.ShortName, &full, &v.account.Hidden, &v.account.PrimaryAccount, &v.guid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if v.enrolment != d.EnrolmentID {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err = escrowcustody.RequireCurrentGeneration(ctx, tx, v.enrolment, v.channel, v.generation); err != nil {
		return nil, err
	}
	held, err := readSealed(ctx, tx, v.id, v.enrolment, v.channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	password, err := openPassword(ctx, s.custody, held.id, held.sealed)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	hash, err := passwordHash(rand.Reader, password)
	clear(password)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	defer clear(hash)
	switch operation {
	case OperationCreate:
		item := map[string]any{"shortName": v.account.ShortName, "passwordHash": hash, "hidden": v.account.Hidden}
		if full.Valid {
			item["fullName"] = full.String
		}
		// The primary account is still created in Setup Assistant (and keeps
		// automatic login unless something else disables it); only its role is
		// chosen here. The managed user is
		// left to Setup Assistant (no ManagedLocalUserShortName).
		command["SkipPrimarySetupAccountCreation"] = false
		command["SetPrimarySetupAccountAsRegularUser"] = v.account.PrimaryAccount == PrimaryStandard
		command["AutoSetupAdminAccounts"] = []any{item}
	case OperationRotate:
		if !v.guid.Valid || !accountGUID.MatchString(v.guid.String) {
			return nil, mdmcommand.ErrSecretUnavailable
		}
		command["GUID"] = v.guid.String
		command["passwordHash"] = hash
	}
	body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": command})
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return body, nil
}

// ObserveSecretResult settles the custody version an authenticated, in-flight
// AccountConfiguration or SetAutoAdminPassword answer belongs to. An
// acknowledgement makes the version current and supersedes every other version
// of the device. A refusal fails it and changes nothing else: after a refused
// rotation the previous version stays current and revealable.
func (s *Service) ObserveSecretResult(ctx context.Context, tx pgx.Tx, r mdmcommand.SecretResult) error {
	if s == nil || tx == nil || r.CommandID == uuid.Nil || r.EnrolmentID == uuid.Nil || r.DeviceChannelID == "" || r.ReceivedAt.IsZero() {
		return nil
	}
	var operation string
	switch r.RequestType {
	case commandAccountConfiguration:
		operation = OperationCreate
	case commandSetAutoAdminPassword:
		operation = OperationRotate
	default:
		return nil
	}
	now := r.ReceivedAt.UTC()
	if operation == OperationCreate {
		state := "failed"
		if r.Status == "Acknowledged" {
			state = "acknowledged"
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_ade_primary_account_prefills SET state=$4,updated_at=$5,resolved_at=$5 WHERE command_id=$1 AND device_channel_id=$2 AND enrolment_id=$3 AND state='pending'`, r.CommandID, r.DeviceChannelID, r.EnrolmentID, state, now); err != nil {
			return err
		}
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_ade_local_admin_custody WHERE command_id=$1 AND state='pending' AND operation=$2 AND device_channel_id=$3 AND enrolment_id=$4 FOR UPDATE`, r.CommandID, operation, r.DeviceChannelID, r.EnrolmentID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if r.Status != "Acknowledged" {
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateFailed, now)
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_ade_local_admin_custody SET state='superseded', updated_at=$3 WHERE device_channel_id=$1 AND id<>$2 AND state IN ('current','uncertain')`, r.DeviceChannelID, id, now); err != nil {
		return err
	}
	return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateCurrent, now)
}

// settle persists the effective state of pending versions that can no longer
// be answered and audits each. The caller holds the device channel lock.
func (s *Service) settle(ctx context.Context, tx pgx.Tx, facts deviceFacts, now time.Time) error {
	open, err := readVersions(ctx, tx, deviceScope(facts), maximumSettleVersions, selectPending, uuid.Nil, true)
	if err != nil {
		return err
	}
	for _, v := range open {
		if state := v.effective(); state != v.stored {
			if err = s.resolve(ctx, tx, v.id, v.enrolment, v.operation, state, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolve moves one pending version to a terminal state and audits it.
func (s *Service) resolve(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, operation, state string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_ade_local_admin_custody SET state=$2, resolved_at=$3, updated_at=$3 WHERE id=$1 AND state='pending'`, id, state, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	entry, err := audit.NewMDMLocalAdminCredentialResolved(audit.Server(), enrolment, id, operation, state, now)
	if err != nil {
		return err
	}
	return s.appender.Append(ctx, tx, entry)
}
