package fleetconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

const adeDefinitionClass = "ade_definition"

func adeDefinitionRefusal(key, cause string) error {
	return GitReferenceRefusal{cause: "ADE definition " + key + ": " + cause}
}

// storedDefinition is one definition as the ADE writer recorded it.
type storedDefinition struct {
	platform      string
	major, minor  int
	raw           []byte
	prefill, lock bool
}

// spec projects the portable part. The enrolment URL and the support contact
// come from this installation, so they are not compared with Git.
func (d storedDefinition) spec() (gitADESpec, error) {
	var p ade.ProfileDefinition
	if json.Unmarshal(d.raw, &p) != nil {
		return gitADESpec{}, failure("unavailable")
	}
	return gitADESpec{ProfileName: p.ProfileName, Platform: d.platform, OSMajor: d.major, OSMinor: d.minor,
		IsMandatory: p.IsMandatory, IsSupervised: p.IsSupervised, IsMDMRemovable: p.IsMDMRemovable, AwaitDeviceConfigured: p.AwaitDeviceConfigured,
		SkipSetupItems: append([]string{}, p.SkipSetupItems...), RequireSignIn: p.ConfigurationWebURL != "", PrefillPrimaryAccount: d.prefill, LockPrimaryAccount: d.lock,
		AutoAdvanceSetup: p.AutoAdvanceSetup, Language: p.Language, Region: p.Region}, nil
}

// boundDefinition is the last definition an apply asked Apple for under a key,
// and the profile Apple still holds for it.
type boundDefinition struct {
	revision  int64
	server    string
	outcome   string
	requested storedDefinition
	current   storedDefinition
	published bool
}

// loadADEDefinitions adds the definitions bound to keys. A complete scope covers
// only declared ones: the ADEProfile backup records list every definition here.
func (loader PostgresLoader) loadADEDefinitions(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys, limits Limits) error {
	declared := map[string]bool{}
	for _, d := range loader.Documents {
		if d.Resource.Kind == gitADEDefinition {
			declared[d.Resource.Key] = true
		}
	}
	bound, err := keys.bound(adeDefinitionClass, gitADEDefinition, snapshot.Scope, declared)
	if err != nil || len(bound) == 0 {
		return err
	}
	live, err := readBoundDefinitions(ctx, q, slices.Collect(maps.Values(bound)))
	if err != nil {
		return err
	}
	server, err := adeprofile.RegisteredServer(ctx, q)
	if err != nil {
		return failure("unavailable")
	}
	for _, key := range slices.Sorted(maps.Keys(bound)) {
		row, found := live[bound[key]]
		if !found {
			return failure("unavailable")
		}
		if declared[key] && server != "" && server != row.server {
			return adeDefinitionRefusal(key, "this key belongs to a definition in another Apple account. Use a new key")
		}
		// Apple's answer decides what is live. While it is awaited the request is.
		// Without an answer or a usable profile, the next plan has to ask again.
		stored, missing := row.requested, false
		if row.outcome != adeprofile.OutcomePending {
			if row.published {
				stored = row.current
			} else {
				missing = true
			}
		}
		if missing && !declared[key] {
			continue
		}
		spec, err := stored.spec()
		if err != nil {
			return err
		}
		resource, err := canonicalLive(gitADEDefinition, key, uint64(row.revision), key, spec, limits) // #nosec G115 -- the schema requires a positive revision.
		if err != nil {
			return err
		}
		resource.ID, resource.withdrawn = bound[key].String(), missing
		snapshot.Resources = append(snapshot.Resources, resource)
	}
	return nil
}

func readBoundDefinitions(ctx context.Context, q Queryer, ids []uuid.UUID) (map[uuid.UUID]boundDefinition, error) {
	rows, err := q.Query(ctx, `SELECT d.id,d.revision,d.server_id,c.outcome,
 c.platform,c.os_major,c.os_minor,c.definition::text,c.prefill_primary_account,c.lock_primary_account,
 p.profile_uuid IS NOT NULL,coalesce(p.platform,''),coalesce(p.os_major,0),coalesce(p.os_minor,0),coalesce(p.definition::text,''),
 coalesce(si.prefill_primary_account,false),coalesce(si.lock_primary_account,false)
FROM fleet_config_ade_definitions d
JOIN mdm_ade_profile_changes c ON c.id=d.change_id
LEFT JOIN mdm_ade_profiles p ON p.server_id=d.server_id AND p.retired_at IS NULL
 AND p.profile_uuid=CASE WHEN c.outcome='completed' THEN c.profile_uuid ELSE d.profile_uuid END
LEFT JOIN mdm_ade_sign_in_policies si ON si.server_id=p.server_id AND si.profile_uuid=p.profile_uuid
WHERE d.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	live := map[uuid.UUID]boundDefinition{}
	for rows.Next() {
		var id uuid.UUID
		var row boundDefinition
		if rows.Scan(&id, &row.revision, &row.server, &row.outcome,
			&row.requested.platform, &row.requested.major, &row.requested.minor, &row.requested.raw, &row.requested.prefill, &row.requested.lock,
			&row.published, &row.current.platform, &row.current.major, &row.current.minor, &row.current.raw, &row.current.prefill, &row.current.lock) != nil {
			return nil, failure("unavailable")
		}
		live[id] = row
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return live, nil
}

// applyADEDefinition queues a new definition and points the key at it. Apple's
// profiles cannot be edited, so a change never rewrites an earlier one, and the
// devices and defaults that use the earlier one keep it.
func (service *ApplyService) applyADEDefinition(ctx context.Context, tx pgx.Tx, write applyWrite, entry PlanEntry, resource Resource, current LiveResource) (string, error) {
	if service.definitions == nil {
		return "", adeDefinitionRefusal(entry.Key, "device management is not configured here")
	}
	var spec gitADESpec
	if decodeSpec(resource, &spec) != nil {
		return "", failure("unavailable")
	}
	change := uuid.New()
	server, err := service.definitions.DefineForApplyTx(ctx, tx, write.actor, adeprofile.DefineInput{
		ChangeID: change, Profile: spec.definition(), Target: spec.target(),
		RequireSignIn: spec.RequireSignIn, PrefillPrimaryAccount: spec.PrefillPrimaryAccount, LockPrimaryAccount: spec.LockPrimaryAccount,
		// The organisation's support contact fills these, as in the console.
		OmittedContact: []string{"support_email_address", "support_phone_number"},
	})
	if err != nil {
		return "", adeDefinitionFailure(entry.Key, err)
	}
	digest := sha256.Sum256(resource.Spec)
	if entry.Action == "create" {
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO fleet_config_ade_definitions(id,revision,server_id,definition_sha256,change_id,created_at,updated_at)
VALUES($1,1,$2,$3,$4,statement_timestamp(),statement_timestamp())`, id, server, digest[:], change); err != nil {
			return "", transactionFailure(err)
		}
		return id.String(), nil
	}
	// Keep the last profile Apple accepted, in case it refuses this one.
	tag, err := tx.Exec(ctx, `UPDATE fleet_config_ade_definitions d SET revision=d.revision+1,definition_sha256=$2,change_id=$3,updated_at=greatest(d.created_at,statement_timestamp()),
 profile_uuid=coalesce((SELECT c.profile_uuid FROM mdm_ade_profile_changes c WHERE c.id=d.change_id AND c.outcome='completed'),d.profile_uuid)
WHERE d.id=$1 AND d.server_id=$4 AND d.revision=$5`, current.ID, digest[:], change, server, int64(current.Revision)) // #nosec G115 -- read from a positive bigint.
	if err != nil {
		return "", transactionFailure(err)
	}
	if tag.RowsAffected() != 1 {
		return "", failure("stale-plan")
	}
	return current.ID, nil
}

func adeDefinitionFailure(key string, err error) error {
	switch {
	case errors.Is(err, adeprofile.ErrBusy):
		return adeDefinitionRefusal(key, "Apple has not answered an earlier ADE profile change yet, and takes one at a time. Prepare the plan again when it finishes")
	case errors.Is(err, adeprofile.ErrNoToken):
		return adeDefinitionRefusal(key, "no Automated Device Enrolment token is stored here")
	case errors.Is(err, adeprofile.ErrForbidden):
		return ErrForbidden
	case errors.Is(err, adeprofile.ErrInvalid), errors.Is(err, adeprofile.ErrNonRemovableUnsupervised), errors.Is(err, adesync.ErrInvalid):
		return adeDefinitionRefusal(key, "this installation cannot publish it. Check the support contact in Settings and the definition in Git")
	default:
		return transactionFailure(err)
	}
}

// GitADEDefinition is an ADE definition in Git that this plan leaves out, or
// that Apple has not published. State is no-token, waiting, publishing or failed.
type GitADEDefinition struct {
	Key   string `json:"key"`
	State string `json:"state"`
	// Cause is why Apple's last answer was not a published profile.
	Cause string `json:"cause,omitempty"`
}

// deferADEDefinitions returns the keys this plan has to leave out. Apple takes
// one profile change at a time, so a plan carries at most one new definition,
// and none while another change is waiting. Leaving a key out changes nothing.
func deferADEDefinitions(ctx context.Context, q Queryer, plan Plan) ([]GitADEDefinition, error) {
	writes := []string{}
	for _, entry := range plan.Entries {
		if entry.Kind == gitADEDefinition && (entry.Action == "create" || entry.Action == "update") {
			writes = append(writes, entry.Key)
		}
	}
	if len(writes) == 0 {
		return nil, nil
	}
	server, err := adeprofile.RegisteredServer(ctx, q)
	if err != nil {
		return nil, failure("unavailable")
	}
	state := "no-token"
	if server != "" {
		state = "waiting"
		var busy bool
		if q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_profile_changes WHERE server_id=$1 AND outcome='pending')`, server).Scan(&busy) != nil {
			return nil, failure("unavailable")
		}
		if !busy {
			writes = writes[1:]
		}
	}
	out := make([]GitADEDefinition, 0, len(writes))
	for _, key := range writes {
		out = append(out, GitADEDefinition{Key: key, State: state})
	}
	return out, nil
}

// unpublishedADEDefinitions reports what Apple last said about the planned keys.
func unpublishedADEDefinitions(ctx context.Context, q Queryer, plan Plan) ([]GitADEDefinition, error) {
	actions, keys := map[string]string{}, []string{}
	for _, entry := range plan.Entries {
		if entry.Kind == gitADEDefinition && entry.Action != "create" {
			actions[entry.Key], keys = entry.Action, append(keys, entry.Key)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, `SELECT k.resource_key,c.outcome,coalesce(c.cause,'') FROM fleet_config_resource_keys k
JOIN fleet_config_ade_definitions d ON d.id=k.resource_id
JOIN mdm_ade_profile_changes c ON c.id=d.change_id
WHERE k.resource_class='ade_definition' AND k.resource_key=ANY($1::text[]) AND c.outcome<>'completed' ORDER BY k.resource_key`, keys)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	var out []GitADEDefinition
	for rows.Next() {
		var row GitADEDefinition
		var outcome string
		if rows.Scan(&row.Key, &outcome, &row.Cause) != nil {
			return nil, failure("unavailable")
		}
		row.State = "failed"
		if outcome == adeprofile.OutcomePending {
			row.State = "publishing"
		} else if actions[row.Key] == "noop" {
			// Git went back to the profile Apple already holds.
			continue
		}
		out = append(out, row)
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return out, nil
}
