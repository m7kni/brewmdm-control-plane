package fleetconfig

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func adeProfileKey(server, profile string) string {
	return "imported-adeprofile-" + hashHex([]byte(server+":"+profile))
}

type mdmExportReader struct {
	q         Queryer
	snapshot  *Snapshot
	keys      persistedKeys
	limits    Limits
	remaining uint64
}

func (r *mdmExportReader) append(kind, key, name string, revision uint64, spec any) error {
	resource, err := canonicalLive(kind, key, revision, name, spec, r.limits)
	if err != nil {
		return err
	}
	size := uint64(len(resource.Canonical))
	if size > r.remaining || uint64(len(r.snapshot.Resources)) >= fleetBounds.SnapshotRowsTotal {
		return failure("unavailable")
	}
	r.remaining -= size
	r.snapshot.Resources = append(r.snapshot.Resources, resource)
	return nil
}

func wantsKind(s Scope, kind string) bool {
	return selected(s, kind, "")
}

func wantsImportedKind(s Scope, kind string) bool {
	if wantsKind(s, kind) {
		return true
	}
	for _, key := range s.Keys {
		if strings.HasPrefix(key, "imported-"+strings.ToLower(kind)+"-") {
			return true
		}
	}
	return false
}

func (r *mdmExportReader) load(ctx context.Context) error {
	if selected(r.snapshot.Scope, "AppleBusinessBinding", appleBusinessBindingKey) {
		if err := r.binding(ctx); err != nil {
			return err
		}
	}
	if wantsImportedKind(r.snapshot.Scope, "ADEProfile") {
		if err := r.adeProfiles(ctx); err != nil {
			return err
		}
	}
	if wantsImportedKind(r.snapshot.Scope, "MDMEditorProfile") {
		if err := r.editorProfiles(ctx); err != nil {
			return err
		}
	}
	if wantsImportedKind(r.snapshot.Scope, "MDMProfile") {
		if err := r.uploadedProfiles(ctx); err != nil {
			return err
		}
	}
	if wantsImportedKind(r.snapshot.Scope, "MDMLayerPriority") {
		return r.layerPriorities(ctx)
	}
	return nil
}

func (r *mdmExportReader) binding(ctx context.Context) error {
	// This setting stores two non-secret identifiers. No credential resolver,
	// credential observation table or custody table participates in export.
	var raw []byte
	var revision uint64
	err := r.q.QueryRow(ctx, `SELECT value::text, revision FROM runtime_settings WHERE key=$1`, runtimesettings.AppleBusinessBinding.Key()).Scan(&raw, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return failure("unavailable")
	}
	var binding string
	if parsed, err := parseJSON(raw); err != nil || decodeValue(parsed, &binding) != nil {
		return failure("unrepresentable-resource")
	}
	if binding == "" {
		return nil
	}
	service, version, ok := runtimesettings.ParseAppleBusinessBinding(binding)
	if !ok {
		return failure("unrepresentable-resource")
	}
	spec := appleBusinessSpec{Name: "Apple Business", ServiceID: service, CredentialVersion: version}
	return r.append("AppleBusinessBinding", appleBusinessBindingKey, spec.Name, revision, spec)
}

func (r *mdmExportReader) loadRows(ctx context.Context, kind, query string, sized bool, read func(pgx.Rows) error, extra ...any) error {
	scope := r.snapshot.Scope
	limit := int64(fleetBounds.SnapshotRowsPerKind) + 1 // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	args := []any{wantsKind(scope, kind), append([]string{}, scope.Keys...), limit}
	if sized {
		args = append(args, int64(fleetBounds.ResourceBytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	}
	rows, err := r.q.Query(ctx, query, append(args, extra...)...)
	if err != nil {
		return failure("unavailable")
	}
	defer rows.Close()
	var count int64
	for rows.Next() {
		count++
		if count == limit {
			return failure("unavailable")
		}
		if err = read(rows); err != nil {
			return err
		}
	}
	if rows.Err() != nil {
		return failure("unavailable")
	}
	return nil
}

func (r *mdmExportReader) adeProfiles(ctx context.Context) error {
	bounds, err := adeprofile.LimitsV1()
	if err != nil {
		return failure("unavailable")
	}
	// Only locally authored definitions. The stored URLs are checked but not
	// copied. The roster uses the same observation predicate as the ADE
	// profiles view, not historical assignment receipts or credential data.
	// Keep one extra row per profile to refuse over-bound rosters, not truncate.
	const query = `WITH selected AS MATERIALIZED (
		SELECT server_id, profile_uuid, platform, os_major, os_minor, retired_at IS NOT NULL AS retired,
			CASE WHEN octet_length(definition::text) <= $4 THEN definition::text END AS definition
		FROM mdm_ade_profiles WHERE defined_credential_version IS NOT NULL
		AND ($1::boolean OR 'imported-adeprofile-'||encode(sha256(convert_to(server_id||':'||profile_uuid, 'UTF8')),'hex') = ANY($2::text[]))
		ORDER BY server_id, profile_uuid LIMIT $3
	), assignment_rows AS (
		SELECT p.server_id, p.profile_uuid, d.serial_number,
			row_number() OVER (PARTITION BY p.server_id, p.profile_uuid ORDER BY d.serial_number) AS n
		FROM selected p JOIN mdm_ade_devices d ON d.server_id=p.server_id AND d.document->>'profile_uuid'=p.profile_uuid
		WHERE NOT d.deleted AND d.document->>'profile_status' IN ('assigned','pushed')
	), assignments AS (
		SELECT server_id, profile_uuid, array_agg(serial_number ORDER BY n) AS serials
		FROM assignment_rows WHERE n <= $5 GROUP BY server_id, profile_uuid
	)
	SELECT p.server_id, p.profile_uuid, p.platform, p.os_major, p.os_minor, p.retired, p.definition,
		COALESCE(a.serials, ARRAY[]::varchar[]), si.profile_uuid IS NOT NULL,
		COALESCE(si.prefill_primary_account,false), COALESCE(si.lock_primary_account,false)
		FROM selected p LEFT JOIN assignments a USING (server_id, profile_uuid)
		LEFT JOIN mdm_ade_sign_in_policies si ON (p.server_id,p.profile_uuid)=(si.server_id,si.profile_uuid)
		ORDER BY p.server_id, p.profile_uuid`
	return r.loadRows(ctx, "ADEProfile", query, true, func(row pgx.Rows) error {
		var spec adeProfileSpec
		var raw []byte
		var retired bool
		var serials []string
		if row.Scan(&spec.ServerID, &spec.ProfileUUID, &spec.Platform, &spec.OSMajor, &spec.OSMinor, &retired, &raw, &serials,
			&spec.RequireSignIn, &spec.PrefillPrimaryAccount, &spec.LockPrimaryAccount) != nil {
			return failure("unavailable")
		}
		if len(serials) > bounds.AssignmentDevices {
			return failure("unrepresentable-resource")
		}
		for _, serial := range serials {
			spec.AssignedDeviceIDs = append(spec.AssignedDeviceIDs, aderead.RecordID(serial))
		}
		spec.Retired = &retired
		if err := loadADEDefinition(raw, &spec); err != nil {
			return err
		}
		return r.append("ADEProfile", adeProfileKey(spec.ServerID, spec.ProfileUUID), spec.Name, 1, spec)
	}, bounds.AssignmentDevices+1)
}

func loadADEDefinition(raw []byte, s *adeProfileSpec) error {
	if raw == nil {
		return failure("unavailable")
	}
	v, err := parseJSON(raw)
	if err != nil {
		return failure("unrepresentable-resource")
	}
	fields, err := object(v, []string{"profile_name", "url", "is_mandatory", "is_supervised", "is_mdm_removable", "await_device_configured", "skip_setup_items"}, "department", "support_phone_number", "support_email_address", "auto_advance_setup", "language", "region", "configuration_web_url")
	if err != nil {
		return failure("unrepresentable-resource")
	}
	// The ADE writer serialises a nil skip list as null. Both spellings mean
	// no skipped items; emit only the canonical array form.
	if fields["skip_setup_items"] == nil {
		fields["skip_setup_items"] = []any{}
	}
	var p ade.ProfileDefinition
	if decodeValue(fields, &p) != nil {
		return failure("unrepresentable-resource")
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.EscapedPath() != "/mdm/v1/ade/enroll" || u.ForceQuery || u.RawQuery != "" || strings.Contains(p.URL, "#") {
		return failure("unrepresentable-resource")
	}
	// If publication and its local policy have not both settled, do not
	// export a definition that would silently drop the primary-account policy.
	webURL, hasWebURL := fields["configuration_web_url"]
	u.Path, u.RawPath = "/mdm/v1/ade/auth", ""
	if hasWebURL != s.RequireSignIn || (hasWebURL && webURL != u.String()) {
		return failure("unrepresentable-resource")
	}
	s.Name, s.IsMandatory, s.IsSupervised, s.IsMDMRemovable = p.ProfileName, p.IsMandatory, p.IsSupervised, p.IsMDMRemovable
	s.AwaitDeviceConfigured, s.SkipSetupItems = p.AwaitDeviceConfigured, p.SkipSetupItems
	s.Department, s.SupportPhoneNumber, s.SupportEmailAddress = p.Department, p.SupportPhoneNumber, p.SupportEmailAddress
	s.AutoAdvanceSetup, s.Language, s.Region = p.AutoAdvanceSetup, p.Language, p.Region
	return nil
}

func (r *mdmExportReader) editorProfiles(ctx context.Context) error {
	// Read only the current authoring source, not the generated plist, escrow
	// certificates, recovery material, delivery state or composed evaluations.
	const query = `SELECT d.id::text, d.editor_kind, d.profile_identifier,
		COALESCE(rev.filevault_display_name, p.display_name, l.display_name, d.profile_identifier),
		CASE WHEN l.group_id IS NULL THEN COALESCE(l.enrolment_id, d.enrolment_id)::text END,
		COALESCE(l.group_id::text, ''), CASE WHEN rule.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END,
		schedule.interval_months, COALESCE(l.current_revision, direct.generation),
		CASE WHEN octet_length(rev.canonical_payload::text) <= $4 THEN rev.canonical_payload::text END
		FROM mdm_profile_documents d
		JOIN mdm_profile_document_revisions rev ON rev.id=d.current_revision_id
		LEFT JOIN mdm_profiles p ON p.id=rev.profile_id
		LEFT JOIN mdm_profile_assignments direct ON direct.id=d.assignment_id
		LEFT JOIN mdm_layer_assignments l ON l.id=d.layer_assignment_id
		LEFT JOIN mdm_layer_assignment_revisions layer_rev ON (layer_rev.assignment_id, layer_rev.revision)=(l.id, l.current_revision)
		LEFT JOIN device_group_rules rule ON rule.group_id=l.group_id
		LEFT JOIN mdm_filevault_rotation_schedules schedule ON schedule.document_id=d.id
		WHERE d.editor_kind IN ('pppc','filevault')
		AND ((direct.desired_present AND direct.desired_profile_id=rev.profile_id)
			OR (direct.id IS NOT NULL AND NOT direct.desired_present AND d.editor_kind='filevault' AND rev.profile_id IS NULL)
			OR (layer_rev.state='claim' AND layer_rev.profile_id IS NOT DISTINCT FROM rev.profile_id))
		AND ($1::boolean OR 'imported-mdmeditorprofile-'||d.id::text = ANY($2::text[])) ORDER BY d.id LIMIT $3`
	return r.loadRows(ctx, "MDMEditorProfile", query, true, func(row pgx.Rows) error {
		var spec editorProfileSpec
		var id, editor, groupID, groupKind string
		var enrolment *string
		var revision uint64
		var raw []byte
		if row.Scan(&id, &editor, &spec.ProfileIdentifier, &spec.Name, &enrolment, &groupID, &groupKind, &spec.RotationIntervalMonths, &revision, &raw) != nil || raw == nil {
			return failure("unavailable")
		}
		if enrolment != nil {
			spec.EnrolmentID = *enrolment
		} else if groupID != "" {
			spec.Group = &groupRef{Kind: groupKind, Key: r.keys.key("group", groupKind, groupID)}
		}
		if editorPolicy(editor, raw, &spec) != nil {
			return failure("unrepresentable-resource")
		}
		return r.append("MDMEditorProfile", importedKey("MDMEditorProfile", id), spec.Name, revision, spec)
	})
}

func (r *mdmExportReader) layerPriorities(ctx context.Context) error {
	const query = `SELECT g.id::text, g.name, p.priority, p.priority_revision,
		CASE WHEN rule.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END
		FROM mdm_layer_group_priorities p JOIN device_groups g ON g.id=p.group_id
		LEFT JOIN device_group_rules rule ON rule.group_id=g.id
		WHERE $1::boolean OR 'imported-mdmlayerpriority-'||g.id::text = ANY($2::text[]) ORDER BY g.id LIMIT $3`
	return r.loadRows(ctx, "MDMLayerPriority", query, false, func(row pgx.Rows) error {
		var spec layerPrioritySpec
		var id string
		var revision uint64
		if row.Scan(&id, &spec.Name, &spec.Priority, &revision, &spec.Group.Kind) != nil {
			return failure("unavailable")
		}
		spec.Group.Key = r.keys.key("group", spec.Group.Kind, id)
		return r.append("MDMLayerPriority", importedKey("MDMLayerPriority", id), spec.Name, revision, spec)
	})
}

func (r *mdmExportReader) uploadedProfiles(ctx context.Context) error {
	// Uploaded and library profiles, with the devices, groups and standing
	// audiences whose current assignment claims them. An identifier with no
	// live claim exports only its newest stored bytes; superseded revisions are
	// history, not configuration.
	const query = `WITH live AS (
		SELECT revision.profile_id, layer.enrolment_id, layer.group_id, layer.id AS assignment_id, layer.selector_kind, layer.selector_platform
		FROM mdm_layer_assignments layer
		JOIN mdm_layer_assignment_revisions revision ON (revision.assignment_id, revision.revision)=(layer.id, layer.current_revision)
		WHERE revision.state='claim' AND revision.profile_id IS NOT NULL
		UNION
		SELECT desired_profile_id, enrolment_id, NULL::uuid, NULL::uuid, 'device', NULL::text FROM mdm_profile_assignments
		WHERE desired_present AND desired_profile_id IS NOT NULL
	), uploads AS (
		SELECT id, profile_identifier, display_name, raw_profile, created_at FROM mdm_profiles WHERE source='raw_upload'
	), picked AS (
		SELECT upload.id FROM uploads upload WHERE EXISTS (SELECT 1 FROM live WHERE live.profile_id=upload.id)
		UNION
		(SELECT DISTINCT ON (upload.profile_identifier) upload.id FROM uploads upload
		WHERE NOT EXISTS (SELECT 1 FROM live JOIN uploads claimed ON claimed.id=live.profile_id WHERE claimed.profile_identifier=upload.profile_identifier)
		ORDER BY upload.profile_identifier, upload.created_at DESC, upload.id DESC)
	)
	SELECT upload.id::text, upload.display_name,
		CASE WHEN octet_length(upload.raw_profile) <= $4 THEN upload.raw_profile END,
		COALESCE((SELECT array_agg(target.id ORDER BY target.id) FROM (SELECT DISTINCT live.enrolment_id::text AS id FROM live
			WHERE live.profile_id=upload.id AND live.enrolment_id IS NOT NULL) target), ARRAY[]::text[]),
		COALESCE((SELECT array_agg(target.ref ORDER BY target.ref) FROM (SELECT DISTINCT
			CASE WHEN rule.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END||' '||live.group_id::text AS ref
			FROM live LEFT JOIN device_group_rules rule ON rule.group_id=live.group_id
			WHERE live.profile_id=upload.id AND live.group_id IS NOT NULL) target), ARRAY[]::text[]),
		COALESCE((SELECT array_agg(target.audience ORDER BY target.audience) FROM (SELECT DISTINCT
			COALESCE(live.selector_platform,'')||'|'||COALESCE((SELECT string_agg(
				CASE WHEN rule.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END||' '||exclusion.group_id::text, ',' ORDER BY exclusion.group_id)
				FROM mdm_standing_profile_exclusions exclusion LEFT JOIN device_group_rules rule ON rule.group_id=exclusion.group_id
				WHERE exclusion.assignment_id=live.assignment_id), '') AS audience
			FROM live WHERE live.profile_id=upload.id AND live.selector_kind='all-devices') target), ARRAY[]::text[])
		FROM uploads upload JOIN picked USING (id)
		WHERE $1::boolean OR 'imported-mdmprofile-'||upload.id::text = ANY($2::text[])
		ORDER BY upload.id LIMIT $3`
	return r.loadRows(ctx, "MDMProfile", query, true, func(row pgx.Rows) error {
		var id, displayName string
		var raw []byte
		var enrolments, groups, standing []string
		if row.Scan(&id, &displayName, &raw, &enrolments, &groups, &standing) != nil {
			return failure("unavailable")
		}
		if raw == nil {
			return failure("unrepresentable-resource")
		}
		// Secret-bearing members are masked by key name and payload path,
		// never by looking inside a value. Unmasked bytes are copied exactly.
		content, masked, err := maskProfile(raw)
		if err != nil {
			return failure("unrepresentable-resource")
		}
		spec := uploadedProfileSpec{Name: uploadedProfileName(displayName), Mobileconfig: base64.StdEncoding.EncodeToString(content), MaskedPaths: masked, EnrolmentIDs: enrolments}
		group := func(ref string) (groupRef, error) {
			kind, groupID, ok := strings.Cut(ref, " ")
			if !ok {
				return groupRef{}, failure("unavailable")
			}
			return groupRef{Kind: kind, Key: r.keys.key("group", kind, groupID)}, nil
		}
		for _, ref := range groups {
			target, err := group(ref)
			if err != nil {
				return err
			}
			spec.Groups = append(spec.Groups, target)
		}
		// A standing audience has no enrolment or group target. Keep its
		// platform and excluded groups so the backup shows who it covers.
		for _, entry := range standing {
			platform, exclusions, ok := strings.Cut(entry, "|")
			if !ok {
				return failure("unavailable")
			}
			audience := standingAudience{Platform: platform}
			if exclusions != "" {
				for _, ref := range strings.Split(exclusions, ",") {
					excluded, err := group(ref)
					if err != nil {
						return err
					}
					audience.ExcludeGroups = append(audience.ExcludeGroups, excluded)
				}
			}
			spec.AllDevices = append(spec.AllDevices, audience)
		}
		return r.append("MDMProfile", importedKey("MDMProfile", id), spec.Name, 1, spec)
	})
}
