package report_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type scopedReportsFixture struct {
	ctx          context.Context
	h            *testdb.Harness
	db           *pgxpool.Pool
	now          time.Time
	owner        auth.Session
	limited      auth.Session
	unrestricted auth.Session
	reportsOnly  auth.Session
	groupA       uuid.UUID
	groupB       uuid.UUID
	groupC       uuid.UUID
	macOverlap   uuid.UUID
	macOnlyA     uuid.UUID
	macHidden    uuid.UUID
	enrolOverlap uuid.UUID
	enrolHidden  uuid.UUID
}

func newScopedReportsFixture(t *testing.T) *scopedReportsFixture {
	t.Helper()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	db := h.ApplicationPool()
	now := time.Now().UTC().Truncate(time.Second)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("exec %q: %v", sql, err)
		}
	}

	exec(`INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at)
		VALUES (true, 7, 30, 60, 100, 1, $1)`, now)

	seedSession := func(role string, customRole *uuid.UUID) auth.Session {
		t.Helper()
		spec := rolefixture.RoleSpec{Role: role}
		if customRole != nil {
			spec.CustomRoleID = uuid.NullUUID{UUID: *customRole, Valid: true}
		}
		userID, err := rolefixture.Create(ctx, db, spec)
		if err != nil {
			t.Fatalf("create user %s: %v", role, err)
		}
		sessionID := uuid.New()
		sessionHash := sha256.Sum256([]byte("session-" + sessionID.String()))
		csrfHash := sha256.Sum256([]byte("csrf-" + sessionID.String()))
		exec(`INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
			VALUES ($1, $2, 'general', $3, $4, $5, $5, $6, $6)`,
			sessionID, userID, sessionHash[:], csrfHash[:], now.Add(-time.Minute), now.Add(time.Hour))
		testdb.SignIn(ctx, t, db, sessionID)
		return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	}

	owner := seedSession("owner", nil)
	limited := seedSession("auditor", nil)
	unrestricted := seedSession("auditor", nil)

	customRoleID := uuid.New()
	exec(`INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
		VALUES ($1, 'Scoped reports only', 1, $2, $3, $2, $3)`, customRoleID, owner.UserID, now)
	exec(`INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, 'reports.read')`, customRoleID)
	reportsOnly := seedSession("custom", &customRoleID)

	f := &scopedReportsFixture{
		ctx:          ctx,
		h:            h,
		db:           db,
		now:          now,
		owner:        owner,
		limited:      limited,
		unrestricted: unrestricted,
		reportsOnly:  reportsOnly,
		groupA:       uuid.New(),
		groupB:       uuid.New(),
		groupC:       uuid.New(),
		macOverlap:   uuid.New(),
		macOnlyA:     uuid.New(),
		macHidden:    uuid.New(),
		enrolOverlap: uuid.New(),
		enrolHidden:  uuid.New(),
	}

	ownerUUID := uuid.MustParse(owner.UserID)
	for _, dev := range []struct {
		id      uuid.UUID
		name    string
		variant string
	}{
		{f.macOverlap, "mac-overlap", "test"},
		{f.macOnlyA, "mac-only-a", "production"},
		{f.macHidden, "mac-hidden", "test"},
	} {
		exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, last_seen_at, first_authoritative_activity_at, enrollment_approving_owner_user_id, platform, homebrew_prefix)
			VALUES ($1, $2, $3, 'active', $4, $4, $4, $5, 'macos', '/opt/homebrew')`,
			dev.id, dev.name, dev.variant, now.Add(-10*time.Minute), ownerUUID)
	}

	// Correlated MDM enrolments for overlap and hidden Macs so posture/title-patch/app assessments cover both.
	for _, item := range []struct {
		enrol uuid.UUID
		agent uuid.UUID
		chanl string
	}{
		{f.enrolOverlap, f.macOverlap, "chan-overlap"},
		{f.enrolHidden, f.macHidden, "chan-hidden"},
	} {
		exec(`INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation)
			VALUES ($1, 'macOS', '26.0', 'macos', 'Mac', gen_random_uuid())`, item.chanl)
		exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, enabled, checked_out, topic, push_magic, token_hex, token_update_tally, last_seen_at)
			VALUES ($1, $2, $2, 'device', true, false, 'topic', 'magic', 'aa', 1, $3)`, item.enrol, item.chanl, now.Add(-5*time.Minute))
		exec(`INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
			VALUES (gen_random_uuid(), $1, $2, 'verified', 'verified', '{}'::jsonb, decode(repeat('ab', 32), 'hex'), $3)`, item.chanl, item.agent, now.Add(-5*time.Minute))
	}

	// Create static groups:
	// - groupA: macOverlap, macOnlyA
	// - groupB: macOverlap (overlapping!)
	// - groupC: macHidden (not permitted!)
	f.createGroup(t, f.groupA, "Group A", []uuid.UUID{f.macOverlap, f.macOnlyA})
	f.createGroup(t, f.groupB, "Group B", []uuid.UUID{f.macOverlap})
	f.createGroup(t, f.groupC, "Group C", []uuid.UUID{f.macHidden})

	if err := rolefixture.SetScope(ctx, db, rolefixture.ScopeSpec{
		UserID:      uuid.MustParse(limited.UserID),
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: ownerUUID, Valid: true},
		SetAt:       now,
		GroupIDs:    []uuid.UUID{f.groupA, f.groupB},
	}); err != nil {
		t.Fatalf("scope limited auditor: %v", err)
	}
	if err := rolefixture.SetScope(ctx, db, rolefixture.ScopeSpec{
		UserID:      uuid.MustParse(reportsOnly.UserID),
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: ownerUUID, Valid: true},
		SetAt:       now,
		GroupIDs:    []uuid.UUID{f.groupA},
	}); err != nil {
		t.Fatalf("scope reports-only custom role: %v", err)
	}

	// Seed inventory, compliance, policy, operations, custom attributes, advisories, and conformance data.
	obsOverlap := f.seedInventory(t, f.macOverlap, "git", "1.0", false, "MIT", now.Add(-5*time.Minute))
	f.seedInventory(t, f.macOverlap, "bad", "2.0", true, "GPL-3.0-only", now.Add(-4*time.Minute))
	obsOnlyA := f.seedInventory(t, f.macOnlyA, "git", "1.0", false, "MIT", now.Add(-5*time.Minute))
	obsHidden := f.seedInventory(t, f.macHidden, "git", "1.0", true, "MIT", now.Add(-5*time.Minute))
	f.seedInventory(t, f.macHidden, "bad", "2.0", true, "GPL-3.0-only", now.Add(-4*time.Minute))

	f.seedCompliance(t, f.macOverlap, "compliant", "executed-contained", now.Add(-5*time.Minute))
	f.seedCompliance(t, f.macOnlyA, "non-compliant", "containment-breach", now.Add(-5*time.Minute))
	f.seedCompliance(t, f.macHidden, "non-compliant", "containment-unknown", now.Add(-5*time.Minute))

	f.seedPolicy(t, ownerUUID, now.Add(-10*time.Minute))

	f.seedOperation(t, f.macOverlap, ownerUUID, "homebrew/core/git", "succeeded", now.Add(-3*time.Minute))
	f.seedOperation(t, f.macOnlyA, ownerUUID, "homebrew/core/git", "failed", now.Add(-3*time.Minute))
	f.seedOperation(t, f.macHidden, ownerUUID, "homebrew/core/secret-pkg", "succeeded", now.Add(-3*time.Minute))

	f.seedCustomAttributes(t, owner, now.Add(-5*time.Minute))
	f.seedAdvisories(t, obsOverlap, obsOnlyA, obsHidden, now.Add(-2*time.Minute))
	f.seedPackageRollups(t, now.Add(-2*time.Minute))

	return f
}

func (f *scopedReportsFixture) createGroup(t *testing.T, id uuid.UUID, name string, members []uuid.UUID) {
	t.Helper()
	tx, err := f.db.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	digest := sha256.Sum256([]byte(id.String() + name + "1"))
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at)
		VALUES ($1, $2, '', 1, $3, $4, $4)`, id, name, f.owner.UserID, f.now); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at)
		VALUES ($1, 1, $2, '', $3, $4, $5)`, id, name, digest[:], f.owner.UserID, f.now); err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) VALUES ($1, 1, $2)`, id, member); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *scopedReportsFixture) publishGroupRevision(t *testing.T, id uuid.UUID, name string, revision int64, members []uuid.UUID) {
	t.Helper()
	tx, err := f.db.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	digest := sha256.Sum256([]byte(id.String() + name + strconv.FormatInt(revision, 10)))
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions (group_id, revision, previous_revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at)
		VALUES ($1, $2, $3, $4, '', $5, $6, $7)`, id, revision, revision-1, name, digest[:], f.owner.UserID, f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `SELECT public.end_device_group_memberships($1, $2, $3::uuid[], ARRAY[]::uuid[])`, id, revision, members); err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id)
			VALUES ($1, $2, $3)
			ON CONFLICT (group_id, endpoint_id) WHERE removed_revision = 9223372036854775807 DO NOTHING`, id, revision, member); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision = $2 WHERE id = $1`, id, revision); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *scopedReportsFixture) seedInventory(t *testing.T, device uuid.UUID, token, version string, outdated bool, licence string, at time.Time) uuid.UUID {
	t.Helper()
	obsID := uuid.New()
	digest := sha256.Sum256([]byte(device.String() + token + version))
	if _, err := f.db.Exec(f.ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, device, digest[:], at); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
		VALUES ($1, $2, $3, $3, $3, $3, 'test', '4.6.0', $4, $5, true, 'baseline')`, device, obsID, at, "hash-"+device.String()+"-"+token, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, accepted_at, content_hash, catalogue_metadata)
		VALUES ($1, $2, $2, $3, $3, $4, '[]'::jsonb)
		ON CONFLICT (device_id) DO UPDATE SET observation_id = EXCLUDED.observation_id, history_observation_id = EXCLUDED.history_observation_id, collected_at = EXCLUDED.collected_at, accepted_at = EXCLUDED.accepted_at, content_hash = EXCLUDED.content_hash`,
		device, obsID, at, "hash-"+device.String()+"-"+token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, license, facts)
		VALUES ($1, 'formula', 'homebrew/core', $2, $3, $4, $5, jsonb_build_object('linkedVersion', $6::text, 'installedVersion', $6::text, 'outdated', $7::boolean, 'installed', jsonb_build_array(jsonb_build_object('installedOnRequest', true))))`,
		device, token, obsID, at, licence, version, outdated); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO device_homebrew_inventory_package_changes (device_id, after_observation_id, kind, tap_key, token, change_kind, after_facts)
		VALUES ($1, $2, 'formula', 'homebrew/core', $3, 'added', jsonb_build_object('installedVersion', $4::text))`, device, obsID, token, version); err != nil {
		t.Fatal(err)
	}
	return obsID
}

func (f *scopedReportsFixture) seedCompliance(t *testing.T, device uuid.UUID, status, outcome string, at time.Time) {
	t.Helper()
	execID := uuid.New()
	digest := sha256.Sum256([]byte(device.String() + status))
	if _, err := f.db.Exec(f.ctx, `INSERT INTO homebrew_containment_reports (device_id, execution_id, request_digest, operation, target_kind, target_identity, effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest, outcome, compliance_status, accepted_at)
		VALUES ($1, $2, $3, 'install', 'formula', 'homebrew/core/git', 1, 'envelope', 'plan', 'pre', $4, $5, $6)`, device, execID, digest[:], outcome, status, at); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO device_homebrew_compliance_state (device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at)
		VALUES ($1, $2, CASE WHEN $2 = 'non-compliant' THEN $3::timestamptz ELSE NULL END, CASE WHEN $2 = 'non-compliant' THEN $3::timestamptz ELSE NULL END, $4, $5, $3::timestamptz)`, device, status, at, execID, outcome); err != nil {
		t.Fatal(err)
	}
}

func (f *scopedReportsFixture) seedPolicy(t *testing.T, owner uuid.UUID, at time.Time) {
	t.Helper()
	var instance uuid.UUID
	if err := f.db.QueryRow(f.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at)
		VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', $7)`, instance, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16), at); err != nil {
		t.Fatal(err)
	}
	forbiddenPkgs := []protocol.EffectivePolicyBundleV2PackageReference{{Kind: "formula", Identity: "homebrew/homebrew-core/bad"}}
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae: protocol.EffectivePolicySectionV2{
			Admission:  protocol.EffectivePolicyAdmissionV2Allowlist,
			Allowed:    []string{"homebrew/homebrew-core/git", "homebrew/homebrew-core/required"},
			Required:   []string{"homebrew/homebrew-core/required"},
			Prohibited: []string{"homebrew/homebrew-core/bad"},
		},
		Casks:             protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
		ForbiddenPackages: &forbiddenPkgs,
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if _, err := f.db.Exec(f.ctx, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
		VALUES ($1, 1, $2, $3, 1, $4, $5)`, uuid.New(), owner, at, canonical, digest[:]); err != nil {
		t.Fatal(err)
	}
}

func (f *scopedReportsFixture) seedOperation(t *testing.T, device, owner uuid.UUID, pkgIdentity, state string, at time.Time) {
	t.Helper()
	key, op := uuid.New(), uuid.New()
	if _, err := f.db.Exec(f.ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', $4)`, key, device, []byte("test-key"), at); err != nil {
		t.Fatal(err)
	}
	digest, reqDigest := sha256.Sum256([]byte(op.String())), sha256.Sum256([]byte("req-"+op.String()))
	if _, err := f.db.Exec(f.ctx, `INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at)
		VALUES ($1, 'console-user', $2, 'homebrew-install', 'formula', $3, $4, $5, $6, $5, 1, $7, $8)`, op, owner, pkgIdentity, digest[:], []byte("{}"), reqDigest[:], at, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO operation_targets (operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version, policy_effective_revision, policy_envelope_digest, state, next_eligible_at, created_at, terminal_at, terminal_disposition)
		VALUES ($1, $2, $3, $4, 1, 1, $4, $5, $6, $6, $6, 'complete')`, op, device, key, digest[:], state, at); err != nil {
		t.Fatal(err)
	}
}

func (f *scopedReportsFixture) seedCustomAttributes(t *testing.T, owner auth.Session, at time.Time) {
	t.Helper()
	svc := customattribute.NewService(f.db)
	def := customattribute.Definition{
		DefinitionID: uuid.NewString(),
		Name:         "Team tag",
		ValueType:    "string",
		Script:       &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo ok"},
	}
	if _, err := svc.Create(f.ctx, owner, 0, []customattribute.Definition{def}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		device uuid.UUID
		val    string
	}{
		{f.macOverlap, "overlap-val"},
		{f.macOnlyA, "group-a-val"},
		{f.macHidden, "secret-hidden-val"},
	} {
		if err := svc.ApplyScriptResult(f.ctx, item.device.String(), customattribute.ScriptResult{
			DefinitionID:   def.DefinitionID,
			ScriptRevision: 1,
			ValueType:      "string",
			StartedAt:      at,
			Value:          item.val,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *scopedReportsFixture) seedAdvisories(t *testing.T, obsOverlap, obsOnlyA, obsHidden uuid.UUID, at time.Time) {
	t.Helper()
	refreshID := uuid.New()
	if _, err := f.db.Exec(f.ctx, `INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at, transition_retention_protected, agent_subjects, agent_observed, agent_assessed, agent_reported, agent_complete, mac_subjects, mac_observed, mac_assessed, mac_reported, mac_complete)
		VALUES ($1, 'osv', 'available', $2, $2, $2, true, 3, 3, 3, 3, true, 0, 0, 0, 0, true)`, refreshID, at); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		device uuid.UUID
		obs    uuid.UUID
		advID  string
	}{
		{f.macOverlap, obsOverlap, "GHSA-aaaa-1111-2222"},
		{f.macOnlyA, obsOnlyA, "GHSA-aaaa-1111-2222"},
		{f.macHidden, obsHidden, "GHSA-zzzz-9999-8888"},
	} {
		if _, err := f.db.Exec(f.ctx, `INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version)
			VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'git', '1.0', 'findings', 'Homebrew', 'git', 'curated', 'fixture', 'v1')`, refreshID, entry.device, entry.obs); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Exec(f.ctx, `INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence)
			VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'git', '1.0', $4, 'high', '[{"events":[{"introduced":"0"}]}]'::jsonb, '2.0', 'osv.dev', 'curated')`, refreshID, entry.device, entry.obs, entry.advID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Exec(f.ctx, `INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity, first_detection_known)
			VALUES ($1, $2, 'formula', 'homebrew/core', 'git', $3, 'detected', '["1.0"]'::jsonb, $4, 'high', true)`, refreshID, entry.device, entry.advID, at); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *scopedReportsFixture) seedPackageRollups(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := f.db.Exec(f.ctx, `INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of)
		VALUES ('formula', 'homebrew/core', 'git', 3, 1, $1), ('formula', 'homebrew/core', 'bad', 2, 2, $1)`, at); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(f.ctx, `INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
		VALUES ('formula', 'homebrew/core', 'git', 'explicit'), ('formula', 'homebrew/core', 'bad', 'explicit')`); err != nil {
		t.Fatal(err)
	}
}

func collectAllPages(ctx context.Context, t *testing.T, generator *report.PostgreSQLGenerator, input report.Inputs, pageRows int) ([]report.Row, int) {
	t.Helper()
	var all []report.Row
	cursor := ""
	pages := 0
	for {
		raw, err := generator.Page(ctx, input, cursor, report.PageBounds{Rows: pageRows, Bytes: 64 << 10})
		if err != nil {
			t.Fatalf("Page(%s, page=%d): %v", input.Type, pages, err)
		}
		var page struct {
			Rows       []report.Row `json:"rows"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("decode page: %v", err)
		}
		all = append(all, page.Rows...)
		pages++
		if page.NextCursor == "" {
			return all, pages
		}
		cursor = page.NextCursor
	}
}

func readCSVRecords(ctx context.Context, t *testing.T, generator *report.PostgreSQLGenerator, input report.Inputs) [][]string {
	t.Helper()
	csvExport, err := generator.ExportCSV(ctx, input)
	if err != nil {
		t.Fatalf("ExportCSV(%s): %v", input.Type, err)
	}
	var buf bytes.Buffer
	if _, err := csvExport.WriteTo(&buf); err != nil {
		t.Fatalf("WriteTo(%s): %v", input.Type, err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV(%s): %v", input.Type, err)
	}
	return records
}

func TestScopedReportsOverlapDeduplicationPaginationAndGroupMove(t *testing.T) {
	t.Parallel()
	f := newScopedReportsFixture(t)
	generator, err := report.NewPostgreSQLGenerator(f.db, 100)
	if err != nil {
		t.Fatal(err)
	}
	window := report.Window{Start: f.now.Add(-time.Hour), End: f.now.Add(time.Hour)}
	inputFor := func(kind report.Type) report.Inputs {
		return report.Inputs{Type: kind, Window: window, GeneratedAt: f.now}
	}

	limitedCtx := devicescope.WithNarrowed(report.WithReportSession(f.ctx, f.limited))
	unrestrictedCtx := report.WithReportSession(f.ctx, f.unrestricted)
	reportsOnlyCtx := devicescope.WithNarrowed(report.WithReportSession(f.ctx, f.reportsOnly))

	// AC2: Report metadata omits patch-compliance for limited Auditor, includes all 8 for unrestricted Auditor,
	// and omits every report lacking its secondary capability for a scoped reports-only custom role.
	limitedTypes, err := generator.AvailableTypes(limitedCtx, f.limited)
	if err != nil {
		t.Fatalf("AvailableTypes(limited): %v", err)
	}
	if slices.Contains(limitedTypes, report.PatchCompliance) {
		t.Fatalf("limited AvailableTypes leaked patch-compliance: %v", limitedTypes)
	}
	if len(limitedTypes) != len(report.Types)-1 {
		t.Fatalf("limited AvailableTypes = %v, want all 7 filterable types", limitedTypes)
	}
	unrestrictedTypes, err := generator.AvailableTypes(unrestrictedCtx, f.unrestricted)
	if err != nil || len(unrestrictedTypes) != len(report.Types) {
		t.Fatalf("unrestricted AvailableTypes = %v, err=%v", unrestrictedTypes, err)
	}
	reportsOnlyTypes, err := generator.AvailableTypes(reportsOnlyCtx, f.reportsOnly)
	if err != nil || len(reportsOnlyTypes) != 0 {
		t.Fatalf("scoped reports-only AvailableTypes = %v, err=%v; want empty", reportsOnlyTypes, err)
	}

	// AC2: Patch compliance is refused for limited Auditor, allowed for unrestricted Auditor.
	if _, err := generator.Page(limitedCtx, inputFor(report.PatchCompliance), "", report.PageBounds{Rows: 20, Bytes: 64 << 10}); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("limited patch-compliance Page err = %v, want auth.ErrSessionUnavailable", err)
	}
	if _, err := generator.ExportCSV(limitedCtx, inputFor(report.PatchCompliance)); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("limited patch-compliance ExportCSV err = %v, want auth.ErrSessionUnavailable", err)
	}
	if _, err := generator.Page(unrestrictedCtx, inputFor(report.PatchCompliance), "", report.PageBounds{Rows: 20, Bytes: 64 << 10}); err != nil {
		t.Fatalf("unrestricted patch-compliance failed: %v", err)
	}
	// Missing secondary capability on a limited caller fails closed.
	if _, err := generator.Page(reportsOnlyCtx, inputFor(report.SoftwareInventory), "", report.PageBounds{Rows: 20, Bytes: 64 << 10}); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("scoped reports-only software-inventory err = %v, want auth.ErrSessionUnavailable", err)
	}

	// AC1: Check every filterable report type for:
	// - exact JSON + CSV row-count agreement
	// - pagination across multiple pages without duplicates
	// - overlapping Mac counted ONCE, hidden Mac absent
	// - unrestricted reader still sees all 3 Macs
	for _, kind := range []report.Type{
		report.CompliancePosture,
		report.SoftwareInventory,
		report.PolicyViolations,
		report.OperationOutcomes,
		report.EndpointUpdateVariants,
		report.TitlePatch,
		report.CustomAttributes,
	} {
		t.Run(string(kind), func(t *testing.T) {
			limitedRows, pages := collectAllPages(limitedCtx, t, generator, inputFor(kind), 1)
			limitedCSV := readCSVRecords(limitedCtx, t, generator, inputFor(kind))
			if len(limitedCSV)-1 != len(limitedRows) {
				t.Fatalf("JSON rows=%d != CSV data rows=%d", len(limitedRows), len(limitedCSV)-1)
			}
			if len(limitedRows) > 1 && pages < 2 {
				t.Fatalf("expected multi-page traversal, got %d pages for %d rows", pages, len(limitedRows))
			}
			encodedLimited, _ := json.Marshal(limitedRows)
			if strings.Contains(string(encodedLimited), f.macHidden.String()) ||
				strings.Contains(string(encodedLimited), "mac-hidden") ||
				strings.Contains(string(encodedLimited), "secret-hidden-val") ||
				strings.Contains(string(encodedLimited), "secret-pkg") {
				t.Fatalf("limited %s leaked hidden device data: %s", kind, encodedLimited)
			}
			for _, rec := range limitedCSV {
				joined := strings.Join(rec, ",")
				if strings.Contains(joined, f.macHidden.String()) || strings.Contains(joined, "mac-hidden") || strings.Contains(joined, "secret-hidden-val") {
					t.Fatalf("limited %s CSV leaked hidden device: %s", kind, joined)
				}
			}

			unrestrictedRows, _ := collectAllPages(unrestrictedCtx, t, generator, inputFor(kind), 50)
			switch kind {
			case report.CompliancePosture:
				// Limited: macOverlap (compliant) + macOnlyA (non-compliant) = 1 compliant, 1 nonCompliant, 0 unknown (NOT 2/1/0!).
				summary := findKind(t, limitedRows, "summary")
				if summary["compliant"] != float64(1) || summary["nonCompliant"] != float64(1) || summary["unknown"] != float64(0) {
					t.Fatalf("limited compliance summary = %#v, want 1/1/0", summary)
				}
				// Unrestricted: 1 compliant, 2 nonCompliant, 0 unknown.
				fullSummary := findKind(t, unrestrictedRows, "summary")
				if fullSummary["compliant"] != float64(1) || fullSummary["nonCompliant"] != float64(2) {
					t.Fatalf("unrestricted compliance summary = %#v, want 1/2/0", fullSummary)
				}
			case report.SoftwareInventory:
				// Limited: git on 2 Macs (macOverlap + macOnlyA), bad on 1 Mac (macOverlap).
				assertCount(t, limitedRows, "package-version", "package", "homebrew/core/git", "deviceCount", float64(2))
				assertCount(t, limitedRows, "package-version", "package", "homebrew/core/bad", "deviceCount", float64(1))
				// Unrestricted: git on 3 Macs, bad on 2 Macs.
				assertCount(t, unrestrictedRows, "package-version", "package", "homebrew/core/git", "deviceCount", float64(3))
				assertCount(t, unrestrictedRows, "package-version", "package", "homebrew/core/bad", "deviceCount", float64(2))
			case report.PolicyViolations:
				assertCount(t, limitedRows, "required-absent-aggregate", "package", "homebrew/core/required", "deviceCount", float64(2))
				assertCount(t, limitedRows, "present-not-allowed-aggregate", "package", "homebrew/core/bad", "deviceCount", float64(1))
				assertCount(t, unrestrictedRows, "required-absent-aggregate", "package", "homebrew/core/required", "deviceCount", float64(3))
				assertCount(t, unrestrictedRows, "present-not-allowed-aggregate", "package", "homebrew/core/bad", "deviceCount", float64(2))
			case report.OperationOutcomes:
				// Limited sees 2 targets (macOverlap succeeded, macOnlyA failed); totalOperationCount for git = 2.
				if countKind(limitedRows, "target-outcome") != 2 {
					t.Fatalf("limited target-outcome count = %d, want 2: %#v", countKind(limitedRows, "target-outcome"), limitedRows)
				}
				if countKind(unrestrictedRows, "target-outcome") != 3 {
					t.Fatalf("unrestricted target-outcome count = %d, want 3", countKind(unrestrictedRows, "target-outcome"))
				}
			case report.EndpointUpdateVariants:
				if len(limitedRows) != 2 {
					t.Fatalf("limited endpoint-update-variants rows = %d, want 2: %#v", len(limitedRows), limitedRows)
				}
				if len(unrestrictedRows) != 3 {
					t.Fatalf("unrestricted endpoint-update-variants rows = %d, want 3", len(unrestrictedRows))
				}
			case report.TitlePatch:
				assertCount(t, limitedRows, "brew-package", "package", "homebrew/core/git", "devicesInstalled", float64(2))
				assertCount(t, unrestrictedRows, "brew-package", "package", "homebrew/core/git", "devicesInstalled", float64(3))
			case report.CustomAttributes:
				if len(limitedRows) != 2 {
					t.Fatalf("limited custom-attributes rows = %d, want 2: %#v", len(limitedRows), limitedRows)
				}
				if len(unrestrictedRows) != 3 {
					t.Fatalf("unrestricted custom-attributes rows = %d, want 3", len(unrestrictedRows))
				}
			}
		})
	}

	// AC1 + AC2: Advisory reads and trend refusal.
	advSvc := advisory.NewReadService(f.db, 50)
	limitedOverview, err := advSvc.Overview(f.ctx, f.limited)
	if err != nil {
		t.Fatalf("advisory Overview(limited): %v", err)
	}
	if limitedOverview.Coverage.AssessedInstallations != 2 || len(limitedOverview.Findings) != 1 || limitedOverview.Findings[0].AffectedInstallations != 2 {
		t.Fatalf("limited advisory overview = %+v, want 2 assessed and 1 finding on 2 devices", limitedOverview)
	}
	unrestrictedOverview, err := advSvc.Overview(f.ctx, f.unrestricted)
	if err != nil || unrestrictedOverview.Coverage.AssessedInstallations != 3 || len(unrestrictedOverview.Findings) != 2 {
		t.Fatalf("unrestricted advisory overview = %+v, err=%v", unrestrictedOverview, err)
	}
	limitedPkgs, err := advSvc.PackageFindings(f.ctx, f.limited)
	if err != nil || len(limitedPkgs.Items) != 1 || limitedPkgs.Items[0].AffectedDevices != 2 {
		t.Fatalf("limited PackageFindings = %+v, err=%v", limitedPkgs, err)
	}
	limitedChanges, err := advSvc.FindingTransitions(f.ctx, f.limited, advisory.FindingTransitionQuery{State: "detected", Search: "git"})
	if err != nil || len(limitedChanges.Items) != 1 || limitedChanges.Items[0].AffectedDevices != 2 {
		t.Fatalf("limited FindingTransitions = %+v, err=%v", limitedChanges, err)
	}
	if _, err := advSvc.OpenFindingTrend(f.ctx, f.limited); !errors.Is(err, advisory.ErrForbidden) {
		t.Fatalf("limited OpenFindingTrend err = %v, want advisory.ErrForbidden", err)
	}
	if trend, err := advSvc.OpenFindingTrend(f.ctx, f.unrestricted); err != nil || len(trend.Items) != 1 {
		t.Fatalf("unrestricted OpenFindingTrend = %+v, err=%v", trend, err)
	}

	// AC1: Conformance service filters findings and assessedDeviceIds without duplicates.
	confSvc := conformance.NewService(f.db, 50)
	limitedConf, err := confSvc.List(f.ctx, f.limited)
	if err != nil {
		t.Fatalf("conformance List(limited): %v", err)
	}
	if len(limitedConf.AssessedDeviceIDs) != 2 || slices.Contains(limitedConf.AssessedDeviceIDs, f.macHidden.String()) {
		t.Fatalf("limited conformance assessedDeviceIds = %v, want 2 authorised devices", limitedConf.AssessedDeviceIDs)
	}
	if len(limitedConf.Items) != 1 || limitedConf.Items[0].DeviceID != f.macOverlap.String() {
		t.Fatalf("limited conformance items = %+v, want only macOverlap", limitedConf.Items)
	}
	unrestrictedConf, err := confSvc.List(f.ctx, f.unrestricted)
	if err != nil || len(unrestrictedConf.AssessedDeviceIDs) != 3 || len(unrestrictedConf.Items) != 2 {
		t.Fatalf("unrestricted conformance = %+v, err=%v", unrestrictedConf, err)
	}

	// Move macOnlyA out of Group A (publish revision 2 with only macOverlap).
	f.publishGroupRevision(t, f.groupA, "Group A", 2, []uuid.UUID{f.macOverlap})
	afterMoveRows, _ := collectAllPages(limitedCtx, t, generator, inputFor(report.EndpointUpdateVariants), 10)
	afterMoveCSV := readCSVRecords(limitedCtx, t, generator, inputFor(report.EndpointUpdateVariants))
	if len(afterMoveRows) != 1 || afterMoveRows[0]["deviceID"] != f.macOverlap.String() || len(afterMoveCSV)-1 != 1 {
		t.Fatalf("after group move: json=%#v csv=%#v, want only macOverlap", afterMoveRows, afterMoveCSV)
	}
	afterMoveInv, _ := collectAllPages(limitedCtx, t, generator, inputFor(report.SoftwareInventory), 10)
	assertCount(t, afterMoveInv, "package-version", "package", "homebrew/core/git", "deviceCount", float64(1))
}

func findKind(t *testing.T, rows []report.Row, kind string) report.Row {
	t.Helper()
	for _, r := range rows {
		if r["kind"] == kind {
			return r
		}
	}
	t.Fatalf("row kind %q not found in %#v", kind, rows)
	return nil
}

func countKind(rows []report.Row, kind string) int {
	n := 0
	for _, r := range rows {
		if r["kind"] == kind {
			n++
		}
	}
	return n
}

func assertCount(t *testing.T, rows []report.Row, kind, matchKey, matchVal, countKey string, want float64) {
	t.Helper()
	for _, r := range rows {
		if r["kind"] == kind && r[matchKey] == matchVal {
			if r[countKey] != want {
				t.Fatalf("%s[%s=%s].%s = %v, want %v", kind, matchKey, matchVal, countKey, r[countKey], want)
			}
			return
		}
	}
	t.Fatalf("missing %s with %s=%s in %#v", kind, matchKey, matchVal, rows)
}
