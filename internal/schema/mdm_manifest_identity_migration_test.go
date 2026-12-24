package schema_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

func TestManifestIdentityMigration114RetainsExact113(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	i := -1
	for n, step := range current.Steps {
		if step.ID == "114" {
			i = n
			break
		}
	}
	if i < 1 || current.Steps[i-1].ID != "113" {
		t.Fatal("114 requires real immediately preceding 113")
	}
	prior := fpSnapshotSource(t, current, i)
	target := current
	if i+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, i+1)
	}
	if prior.HexDigest() != "a9feaffb43b351e01f959705943f049696408b5d42c9b9335e91eb75d2616f71" || target.Steps[i].FromDigest != prior.HexDigest() || target.Steps[i].ToDigest != target.HexDigest() {
		t.Fatal("incorrect 113/114 ledger boundary")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	e := uuid.New()
	channel := "manifest-migration-" + e.String()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, e, channel)
	const body = "immutable pre-origin-switch manifest"
	uri := func(id int) string {
		return fmt.Sprintf("https://old.example.test/mdm/v1/applications/%032x/manifest", id)
	}
	enterprise := func(url string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version) VALUES($1,$2,$3,$4,$5,'https://packages.example.test/p.pkg',sha256('fixture'),1,'fixture','1')`, id, e, uuid.NewString(), url, []byte(body))
		return id
	}
	agent := func(url string, command *uuid.UUID) {
		t.Helper()
		route := "declaration"
		var decl *uuid.UUID
		if command == nil {
			id := uuid.New()
			decl = &id
			exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.package',$2)`, id, id.String())
		} else {
			route = "command"
		}
		exec(`INSERT INTO mdm_agent_package_deliveries(id,enrolment_id,authentication_generation,route,enterprise_delivery_id,declaration_id,manifest_url,manifest,package_url,package_sha256,package_size,chunk_sha256s,bundle_identifier,expected_version,requested_at) VALUES($1,$2,gen_random_uuid(),$3,$4,$5,$6,$7,'https://packages.example.test/p.pkg',sha256('fixture'),1,'[]',$8,'1',clock_timestamp())`, uuid.New(), e, route, command, decl, url, []byte(body), uuid.NewString())
	}
	first := enterprise(uri(1))
	agent(uri(2), nil)
	// Retain within-table and cross-table ambiguity, including identical bodies.
	enterprise(uri(3))
	enterprise(strings.Replace(uri(3), "old.example.test", "other.example.test", 1))
	agent(uri(4), nil)
	agent(strings.Replace(uri(4), "old.example.test", "other.example.test", 1), nil)
	enterprise(uri(5))
	agent(uri(5), nil)
	agent(uri(6), &first) // command-only identity must not be exposed
	for j, url := range []string{
		"https://user@old.example.test/mdm/v1/applications/%032x/manifest",
		"https://old.example.test/wrong/mdm/v1/applications/%032x/manifest",
		"https://old.example.test/mdm/v1/applications/%032x/manifest?query=1",
		"https://old.example.test/mdm/v1/applications/%032x/manifest#fragment",
		"https://old.example.test/mdm/v1/applications/%032x/manifest/extra",
	} {
		enterprise(fmt.Sprintf(url, 10+j))
		agent(fmt.Sprintf(url, 10+j), nil)
	}
	snapshot := func(enterpriseAdded, agentAdded []string) string {
		t.Helper()
		var value string
		if err := h.MigrationPool().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(d) - COALESCE($1::text[], '{}') ORDER BY id) FROM mdm_enterprise_application_deliveries d),
 (SELECT jsonb_agg(to_jsonb(d) - COALESCE($2::text[], '{}') ORDER BY id) FROM mdm_agent_package_deliveries d))::text`, enterpriseAdded, agentAdded).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot(nil, nil)
	fpApply(ctx, t, h, target)
	if snapshot(nil, nil) != before {
		t.Fatal("114 mutated retained rows/URI/body")
	}
	if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
		t.Fatal("upgraded catalogue differs from fresh 114")
	}
	// Keep the exact 114 proof above. The current production reader also
	// checks standing vendor authority, which needs later catalogue tables.
	fpApply(ctx, t, h, current)
	// No old manifest becomes an installer or a definition package.
	var unbound bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT bool_and(num_nonnulls(patcher_publication,patcher_generation,patcher_assignment_id,definition_delivery_id)=0) FROM mdm_enterprise_application_deliveries`).Scan(&unbound); err != nil || !unbound {
		t.Fatalf("retained manifest gained a patcher binding: %v", err)
	}
	// Exclude only columns added after 114: enterprise in 139, 270 and 276, agent
	// in 124 and 205. Compare every original column, including nulls, on every row.
	if snapshot(
		[]string{"requested_by_user_id", "requested_by_session_id", "requested_by_agent_use_id", "observed_at", "observed_version", "patcher_publication", "patcher_generation", "patcher_assignment_id", "definition_delivery_id"},
		[]string{"agent_use_id", "superseded_at"},
	) != before {
		t.Fatal("forward migration changed retained 114 rows/URI/body")
	}
	service, err := appinstall.NewService(h.ApplicationPool(), "https://new.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{1, 2, 3, 4, 5, 6, 10, 11, 12, 13, 14, 99} {
		got, err := service.Manifest(ctx, fmt.Sprintf("%032x", id))
		if id == 1 || id == 2 {
			if err != nil || string(got) != body {
				t.Fatalf("old-origin hit %d: %v", id, err)
			}
		} else if !errors.Is(err, appinstall.ErrInvalidDelivery) || len(got) != 0 {
			t.Fatalf("ambiguous/outlier/command/miss %d returned bytes=%d err=%v", id, len(got), err)
		}
	}
	t.Log("exact 113 -> 114 retains whole rows and matches fresh 114; at current schema all 114 columns are unchanged, old-origin bytes match, and ambiguous/outlier/command-only/miss reads fail closed")
}
