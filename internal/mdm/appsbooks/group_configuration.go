package appsbooks

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ErrSelectionConflict intentionally does not distinguish missing, unassigned,
// replaced or incompatible credential assets.
var ErrSelectionConflict = errors.New("app assignment selection unavailable or changed")

// GroupConfiguration edits only the fields supplied for one selected group.
type GroupConfiguration struct {
	GroupID string `json:"groupId"`
	GroupSelection
}

// GroupSelection is also the optional operations-authorised assignment view.
// AssignmentID identifies the immutable install intent, not Library coverage.
type GroupSelection struct {
	AssignmentID   *string                 `json:"assignmentId,omitempty"`
	Configuration  *ConfigurationSelection `json:"configuration,omitempty"`
	CredentialRefs []CredentialReference   `json:"credentialRefs"`
}

// ConfigurationSelection selects the verified bundle's current Library head.
type ConfigurationSelection struct {
	Bundle       string  `json:"bundleIdentifier"`
	Revision     int64   `json:"revision"`
	Assigned     bool    `json:"assigned"`
	AssignmentID *string `json:"assignmentId,omitempty"`
}

// CredentialReference carries no asset content. RevisionID checks the head at
// selection time; the stored reference follows the declaration, not its bytes.
type CredentialReference struct {
	Kind          string `json:"kind"`
	Identifier    string `json:"identifier"`
	DeclarationID string `json:"declarationId"`
	RevisionID    string `json:"revisionId,omitempty"`
}

// Never expand the ordinary FleetRead response, including for older clients
// with a closed response schema. No sealed Library or asset fields are read.
func groupSelectionSQL() string {
	return `CASE WHEN $2::boolean AND EXISTS (
 SELECT FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[]) s WHERE s.fleet OR s.group_id=a.group_id) THEN
 jsonb_build_object('assignmentId',a.id,'configuration',(
  SELECT jsonb_strip_nulls(jsonb_build_object('bundleIdentifier',b.bundle_identifier,'revision',r.revision,
   'assignmentId',c.id,'assigned',c.id IS NOT NULL))
  FROM mdm_apps_books_asset_bundles b JOIN mdm_app_config_revisions r USING(bundle_identifier)
  LEFT JOIN mdm_app_config_assignments c ON c.bundle_identifier=b.bundle_identifier AND c.group_id=a.group_id AND c.removed_at IS NULL
  WHERE b.adam_id=a.adam_id ORDER BY r.revision DESC LIMIT 1),
 'credentialRefs',COALESCE((SELECT jsonb_agg(jsonb_build_object('kind',k.key,'identifier',v.key,'declarationId',v.value,
  'revisionId',d.current_revision_id) ORDER BY k.key,v.key)
  FROM jsonb_each(a.credential_refs) k CROSS JOIN LATERAL jsonb_each_text(k.value) v
  LEFT JOIN mdm_declarations d ON d.id=v.value::uuid AND ` + builderread.OperatorDeclarationSQL() + ` AND d.declaration_class='asset'), '[]'::jsonb)) END`
}

func selectionID(value *string) (uuid.UUID, error) {
	if value == nil {
		return uuid.Nil, nil
	}
	id, err := canonicalid.Read(*value)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	return id, nil
}

func indexGroupConfigurations(entries []GroupConfiguration, wanted map[uuid.UUID]bool) (map[uuid.UUID]GroupConfiguration, error) {
	out := make(map[uuid.UUID]GroupConfiguration, len(entries))
	for _, entry := range entries {
		group, err := selectionID(&entry.GroupID)
		if err != nil || !wanted[group] || out[group].GroupID != "" || entry.Configuration == nil && entry.CredentialRefs == nil {
			return nil, ErrInvalid
		}
		if _, err := selectionID(entry.AssignmentID); err != nil {
			return nil, err
		}
		if c := entry.Configuration; c != nil {
			if _, err := selectionID(c.AssignmentID); err != nil || c.Revision <= 0 || c.Bundle == "" || !c.Assigned && c.AssignmentID == nil {
				return nil, ErrInvalid
			}
		}
		out[group] = entry
	}
	return out, nil
}

// The PUT replaces the entire asset roster. Check withdrawn groups too, under
// the group writer and the locked actor, rather than trusting the route check.
func checkAssignmentScope(ctx context.Context, tx pgx.Tx, user, unit uuid.UUID, asset Asset, wanted []uuid.UUID) error {
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrAssignmentForbidden
	}
	if err != nil {
		return ErrAssignmentUnavailable
	}
	qualified, err := auth.QualifyForList(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("mdm.appsbooks.group-assignment", authz.OperationsCreate))
	if err != nil {
		return ErrAssignmentForbidden
	}
	var allowed bool
	if err := tx.QueryRow(ctx, `SELECT NOT public.access_restricted($1::uuid, $2::uuid[], false, NULL::uuid[]) OR NOT EXISTS (
 SELECT group_id FROM (SELECT unnest($6::uuid[]) AS group_id UNION SELECT group_id FROM mdm_apps_books_group_assignments
 WHERE (unit_id,adam_id,pricing_param)=($3,$4,$5) AND removed_at IS NULL) g
 WHERE NOT EXISTS (SELECT FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[]) s WHERE s.fleet OR s.group_id=g.group_id))`,
		user, qualified, unit, asset.AdamID, asset.PricingParam, wanted).Scan(&allowed); err != nil {
		return ErrAssignmentUnavailable
	}
	if !allowed {
		return ErrAssignmentForbidden
	}
	return nil
}

func applyGroupConfiguration(ctx context.Context, tx pgx.Tx, actor auth.Session, asset Asset, edit GroupConfiguration, next *groupIntent) error {
	expected, err := selectionID(edit.AssignmentID)
	if err != nil {
		return err
	}
	if next.ID != expected {
		return ErrSelectionConflict
	}
	if c := edit.Configuration; c != nil {
		var verified bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_apps_books_asset_bundles WHERE adam_id=$1 AND bundle_identifier=$2)`, asset.AdamID, c.Bundle).Scan(&verified); err != nil {
			return ErrAssignmentUnavailable
		}
		if !verified {
			return ErrSelectionConflict
		}
		coverage, err := selectionID(c.AssignmentID)
		if err != nil {
			return err
		}
		_, err = appconfig.AssignTx(ctx, tx, actor, c.Bundle, "group", next.Group, c.Assigned, &appconfig.ExpectedAssignment{Revision: c.Revision, ID: coverage})
		switch {
		case errors.Is(err, appconfig.ErrForbidden):
			return ErrAssignmentForbidden
		case errors.Is(err, appconfig.ErrConflict):
			return ErrSelectionConflict
		case errors.Is(err, appconfig.ErrInvalid):
			return ErrInvalid
		case err != nil:
			return ErrAssignmentUnavailable
		}
	}
	if edit.CredentialRefs == nil {
		return nil
	}
	if len(edit.CredentialRefs) == 0 {
		next.Refs = "{}"
		return nil
	}
	return selectCredentialRefs(ctx, tx, next, edit.CredentialRefs)
}

func selectCredentialRefs(ctx context.Context, tx pgx.Tx, next *groupIntent, refs []CredentialReference) error {
	saved := map[string]map[string]string{}
	declarations := map[uuid.UUID]struct{}{}
	for _, r := range refs {
		switch r.Kind {
		case "password", "identity", "certificate":
		default:
			return ErrInvalid
		}
		id, err := selectionID(&r.DeclarationID)
		if err != nil {
			return err
		}
		declarations[id] = struct{}{}
		if _, err := selectionID(&r.RevisionID); err != nil {
			return err
		}
		if strings.TrimSpace(r.Identifier) == "" || strings.ContainsRune(r.Identifier, 0) || saved[r.Kind][r.Identifier] != "" {
			return ErrInvalid
		}
		if saved[r.Kind] == nil {
			saved[r.Kind] = map[string]string{}
		}
		saved[r.Kind][r.Identifier] = r.DeclarationID
	}
	// Share the declaration writer's lock without waiting in reverse order
	// under the group writer. Recheck current coverage after all locks are held.
	queries := mdmdb.New(tx)
	for id := range declarations {
		locked, err := queries.TryLockMDMDeclarationManifest(ctx, pgtype.UUID{Bytes: id, Valid: true})
		if err != nil {
			return ErrAssignmentUnavailable
		}
		if !locked {
			return ErrSelectionConflict
		}
	}
	// Lock the selected heads against replacement. Existing assignments, never
	// this write, must already cover every current device. Delivery must resolve
	// coverage again for the individual enrolment as group membership changes.
	var valid bool
	err := tx.QueryRow(ctx, `WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=$1),
 members AS (`+assignmentMembersSQL+`), targets AS (
 SELECT m.enrolment_id FROM members m JOIN mdm_enrolments e ON e.id=m.enrolment_id
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL),
 requested AS (SELECT * FROM jsonb_to_recordset($2::jsonb) AS r(kind text,"declarationId" uuid,"revisionId" uuid)),
 admitted AS (SELECT d.id FROM requested r JOIN mdm_declarations d ON d.id=r."declarationId" AND d.current_revision_id=r."revisionId"
 WHERE `+builderread.OperatorDeclarationSQL()+` AND d.declaration_class='asset'
 AND CASE r.kind WHEN 'password' THEN d.declaration_type='com.apple.asset.credential.userpassword'
 WHEN 'identity' THEN d.declaration_type IN ('com.apple.asset.credential.identity','com.apple.asset.credential.scep','com.apple.asset.credential.acme')
 WHEN 'certificate' THEN d.declaration_type='com.apple.asset.credential.certificate' ELSE false END
 AND (EXISTS (SELECT FROM mdm_declaration_asset_revisions ar WHERE ar.revision_id=d.current_revision_id AND ar.content_key_version IS NOT NULL)
 OR EXISTS (SELECT FROM mdm_declaration_assets a WHERE a.declaration_id=d.id AND a.content_key_version IS NOT NULL))
 AND NOT EXISTS (SELECT FROM targets t WHERE NOT EXISTS (SELECT FROM mdm_declaration_assignments a
 WHERE a.enrolment_id=t.enrolment_id AND a.declaration_id=d.id AND a.cohort_workload_id IS NULL))
 ORDER BY d.id FOR SHARE OF d)
 SELECT EXISTS(SELECT FROM targets) AND (SELECT count(*) FROM admitted)=(SELECT count(*) FROM requested),$3::jsonb::text`, next.Group, refs, saved).Scan(&valid, &next.Refs)
	if err != nil {
		return ErrAssignmentUnavailable
	}
	if !valid {
		return ErrSelectionConflict
	}
	return nil
}

// Different groups may supply the same reference. A device must never get
// different assets for the same typed app identifier through overlapping groups.
func checkCredentialOverlaps(ctx context.Context, tx pgx.Tx, asset Asset, edits map[uuid.UUID]GroupConfiguration) error {
	var changed []uuid.UUID
	for id, edit := range edits {
		if len(edit.CredentialRefs) > 0 {
			changed = append(changed, id)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	var conflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_apps_books_group_assignments a
 CROSS JOIN LATERAL (WITH groups AS (SELECT id,current_revision FROM device_groups WHERE id=a.group_id) `+assignmentMembersSQL+`) m
 CROSS JOIN LATERAL jsonb_each(a.credential_refs) k CROSS JOIN LATERAL jsonb_each_text(k.value) v
 WHERE a.adam_id=$1 AND a.removed_at IS NULL AND a.credential_refs<>'{}'::jsonb
 GROUP BY m.enrolment_id,k.key,v.key HAVING bool_or(a.group_id=ANY($2::uuid[])) AND count(DISTINCT v.value)>1)`, asset.AdamID, changed).Scan(&conflict); err != nil {
		return ErrAssignmentUnavailable
	}
	if conflict {
		return ErrSelectionConflict
	}
	return nil
}
