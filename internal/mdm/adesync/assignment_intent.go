package adesync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// assignmentIntent is minted only after a confirmed registration commit. It is
// not actor/custody authority. Neither caller-supplied coordinates nor a lookup
// of the latest assignment can stand in for this exact per-request handle.
type assignmentIntent struct {
	id      string
	binding Binding
	profile string
	serials []string
	attempt int
}

func (assignmentIntent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE assignment intent redacted]")
}

type assignmentIntentStore interface {
	registerAssignment(context.Context, Binding, string, []string, int) (assignmentIntent, error)
	completeAssignment(context.Context, assignmentIntent, ade.AssignmentResponse) error
}

func (s *PostgresStore) registerAssignment(ctx context.Context, b Binding, profile string, serials []string, attempt int) (assignmentIntent, error) {
	return s.registerAssignmentIntent(ctx, b, profile, serials, attempt, nil)
}

func (s *PostgresStore) registerAssignmentIntent(ctx context.Context, b Binding, profile string, serials []string, attempt int, defaultChangeID *uuid.UUID) (assignmentIntent, error) {
	empty := assignmentIntent{}
	if !validBinding(b) || !ascii(profile, 255) || len(serials) == 0 || len(serials) > 1000 || attempt < 1 || attempt > maxAssignAttempts {
		return empty, ErrInvalid
	}
	ordered := append([]string(nil), serials...)
	sort.Strings(ordered)
	for n, serial := range ordered {
		if !ascii(serial, 127) || (n > 0 && serial == ordered[n-1]) {
			return empty, ErrInvalid
		}
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return empty, ErrUnavailable
	}
	defer rollback(tx)
	if err = enterSyncStateWrite(ctx, tx, b.ServerID); err != nil {
		return empty, err
	}
	var server string
	if err = tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, b.ServerID).Scan(&server); err != nil {
		return empty, ErrUnavailable
	}
	// Revalidate the profile/device projection under the same fence as sync. No
	// pool acquisition or provider work occurs while this transaction is held.
	// Hold the profile through intent commit so retirement cannot pass the
	// in-use check before seeing this intent. This applies to both writers.
	var active bool
	if err = tx.QueryRow(ctx, `SELECT retired_at IS NULL FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid=$2 FOR SHARE`, b.ServerID, profile).Scan(&active); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return empty, ErrInvalid
		}
		return empty, ErrUnavailable
	}
	if !active {
		return empty, ErrInvalid
	}
	if defaultChangeID != nil {
		rows, err := tx.Query(ctx, defaultAssignmentSerials, b.ServerID, profile, ordered, defaultChangeID)
		if err != nil {
			return empty, ErrUnavailable
		}
		ordered, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return empty, ErrUnavailable
		}
		if len(ordered) == 0 {
			return empty, nil
		}
	} else {
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number=ANY($2::text[]) AND NOT deleted)=$3 AND NOT EXISTS (
 SELECT 1 FROM mdm_ade_assignment_intents i JOIN mdm_ade_default_assignment_intents d USING (intent_id)
 JOIN mdm_ade_profile_changes c ON c.id=d.change_id
 WHERE i.server_id=$1 AND i.serials && $2::text[] AND c.outcome='pending'
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_completions k WHERE k.intent_id=i.intent_id)
 )`, b.ServerID, ordered, len(ordered)).Scan(&valid); err != nil {
			return empty, ErrUnavailable
		}
		if !valid {
			return empty, ErrInvalid
		}
	}
	intent := assignmentIntent{uuid.NewString(), b, profile, ordered, attempt}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_assignment_intents(intent_id,server_id,credential_version,profile_uuid,serials,attempt) VALUES($1,$2,$3,$4,$5,$6)`, intent.id, b.ServerID, b.CredentialVersion, profile, ordered, attempt); err != nil {
		return empty, ErrUnavailable
	}
	if defaultChangeID != nil {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_default_assignment_intents(intent_id,change_id) VALUES($1,$2)`, intent.id, defaultChangeID); err != nil {
			return empty, ErrUnavailable
		}
	}
	if err = tx.Commit(ctx); err != nil {
		// Even if COMMIT actually reached PostgreSQL, an unconfirmed acknowledgement
		// must never release a handle or permit a provider request.
		return empty, ErrUnavailable
	}
	return intent, nil
}

func (s *PostgresStore) completeAssignment(ctx context.Context, intent assignmentIntent, result ade.AssignmentResponse) error {
	if intent.id == "" || !validBinding(intent.binding) || result.ProfileUUID != intent.profile || len(result.Devices) != len(intent.serials) || len(intent.serials) == 0 {
		return ErrInvalid
	}
	for _, serial := range intent.serials {
		switch result.Devices[serial] {
		case "SUCCESS", "THROTTLED", "NOT_ACCESSIBLE", "FAILED":
		default:
			return ErrInvalid
		}
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	if err = enterSyncStateWrite(ctx, tx, intent.binding.ServerID); err != nil {
		return err
	}
	var server string
	if err = tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, intent.binding.ServerID).Scan(&server); err != nil {
		return ErrUnavailable
	}
	var b Binding
	var profile string
	var serials []string
	var attempt int
	var order int64
	if err = tx.QueryRow(ctx, `SELECT server_id,credential_version,profile_uuid,serials,attempt,command_order FROM mdm_ade_assignment_intents WHERE intent_id=$1`, intent.id).Scan(&b.ServerID, &b.CredentialVersion, &profile, &serials, &attempt, &order); err != nil {
		return ErrInvalid
	}
	if b != intent.binding || profile != intent.profile || attempt != intent.attempt || !slices.Equal(serials, intent.serials) {
		return ErrInvalid
	}
	// No idempotency guess, later-success bypass or receipt backfill: this method
	// writes one atomic complete response. Readers consult durable truth even if
	// this commit's acknowledgement is lost. Re-submission is not recovery policy.
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_assignment_completions(intent_id) VALUES($1)`, intent.id); err != nil {
		return ErrUnavailable
	}
	for _, serial := range serials {
		state := result.Devices[serial]
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_assignment_receipts(intent_id,server_id,credential_version,profile_uuid,serial_number,state,observed_at) SELECT $1,$2,$3,$4,$5,$6,completed_at FROM mdm_ade_assignment_completions WHERE intent_id=$1`, intent.id, b.ServerID, b.CredentialVersion, profile, serial, state); err != nil {
			return ErrUnavailable
		}
		// Arrival order is not command order. An older response cannot replace a
		// later command's projection, including across credential generations.
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_assignments(server_id,profile_uuid,serial_number,state,attempt,credential_version,intent_id,observed_at) SELECT $1,$2,$3,$4,$5,$6,$7,completed_at FROM mdm_ade_assignment_completions WHERE intent_id=$7 ON CONFLICT(server_id,profile_uuid,serial_number) DO UPDATE SET state=EXCLUDED.state,attempt=EXCLUDED.attempt,credential_version=EXCLUDED.credential_version,intent_id=EXCLUDED.intent_id,observed_at=EXCLUDED.observed_at WHERE mdm_ade_profile_assignments.intent_id IS NULL OR (SELECT command_order FROM mdm_ade_assignment_intents WHERE intent_id=mdm_ade_profile_assignments.intent_id)<$8`, b.ServerID, profile, serial, state, attempt, b.CredentialVersion, intent.id, order); err != nil {
			return ErrUnavailable
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}
