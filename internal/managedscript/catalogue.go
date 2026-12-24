package managedscript

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// originCatalogue marks a run that a catalogue package asked for. No person asked
// for it, and the script library neither signs nor retries it.
const originCatalogue = "catalogue"

// packageParameters are the names every package script gets besides its own.
const packageParameters = 4

// ErrRevised means a newer revision exists than the one named.
var ErrRevised = errors.New("managed script has a newer revision")

// ApproveForCatalogue checks and share-locks the exact revision that a catalogue
// item is about to run around its package. It must be the latest revision of a live
// library script that runs as root and that today's rules let a Mac run. A
// signed-in user can stop or alter their own script, so its exit code must not
// decide whether a package goes. The caller holds the item lock and has checked
// authority.
func ApproveForCatalogue(ctx context.Context, tx pgx.Tx, script uuid.UUID, revision int64) error {
	var latest int64
	if err := tx.QueryRow(ctx, `SELECT s.latest_revision FROM managed_scripts s WHERE s.id=$1 AND s.archived_at IS NULL
 AND NOT EXISTS (SELECT FROM custom_attribute_scripts c WHERE c.script_id=s.id) FOR SHARE OF s`, script).Scan(&latest); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrUnavailable
	}
	if latest != revision {
		return ErrRevised
	}
	if err := validateDeliveryTarget(ctx, tx, script, revision); err != nil {
		return err
	}
	// One signed entry holds the script's own parameters and the package's.
	var runAs string
	var parameters int
	if err := tx.QueryRow(ctx, `SELECT execution_context,jsonb_array_length(parameters) FROM managed_script_revisions WHERE script_id=$1 AND revision=$2`, script, revision).Scan(&runAs, &parameters); err != nil {
		return ErrUnavailable
	}
	if runAs != ContextRoot || parameters > int(protocol.ScriptWorkV1ParametersPerEntry)-packageParameters {
		return ErrInvalid
	}
	return nil
}

// QueueForCatalogue asks one Mac to run one approved revision once. The caller
// owns the approval and checks it again before the script is signed.
func QueueForCatalogue(ctx context.Context, tx pgx.Tx, device, script uuid.UUID, revision int64, now time.Time) (uuid.UUID, error) {
	request := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		request, script, revision, device, originCatalogue, now, now.Add(time.Duration(limits.RunNowWindowSeconds)*time.Second)); err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return request, nil
}

// CloseCatalogueRequest ends a request that a catalogue package made, because the
// Mac answered it or because the package no longer needs it.
func CloseCatalogueRequest(ctx context.Context, tx pgx.Tx, request uuid.UUID, now time.Time, reason string) error {
	if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason=NULLIF($3,'') WHERE id=$1 AND origin='catalogue' AND completed_at IS NULL`, request, now, reason); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ParseParameters reads a stored revision's parameters.
func ParseParameters(raw []byte) ([]Parameter, error) {
	var parameters []Parameter
	if json.Unmarshal(raw, &parameters) != nil {
		return nil, ErrUnavailable
	}
	return parameters, nil
}
