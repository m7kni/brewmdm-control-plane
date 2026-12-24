package advisory

import (
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/openfindings"
)

// A finding seen again today needs no search through its previous versions.
// Count tuples in the read transaction, independent of the speed of the host.
func TestCurrentFindingDoesNotReadEveryPreviousVersion(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, observation := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "history", "8.10.1")
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `WITH refresh AS (
		INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at,transition_retention_protected)
		SELECT gen_random_uuid(),'osv','available',at,at,at,true
		FROM (SELECT now()-n*interval '1 hour' AS at FROM generate_series(0,4095) n) times
		RETURNING id,completed_at
	), assessments AS (
		INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,
			assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version)
		SELECT id,$1,$2,'formula','homebrew/core','curl',row_number() OVER (ORDER BY completed_at)::text,
			'findings','OSS-Fuzz','curl','curated','test','v1' FROM refresh
		RETURNING *
	), findings AS (
		INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,
			advisory_id,severity,affected_range,source,mapping_confidence)
		SELECT refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,
			'OSV-A','HIGH','[]','osv.dev','curated' FROM assessments
	)
	INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,
		transition_kind,installed_versions,occurred_at,severity,first_detection_known)
	SELECT id,$1,'formula','homebrew/core','curl','OSV-A','detected','["1"]',completed_at,'high',true
	FROM refresh ORDER BY completed_at LIMIT 1`, device, observation); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, "ANALYZE advisory_refreshes, advisory_findings, advisory_finding_transitions, advisory_package_assessments"); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var version string
	var complete bool
	var count, reads int64
	if err := tx.QueryRow(ctx, openfindings.Evidence+` SELECT count(*),min(installed_version),bool_and(NOT incomplete) FROM open_findings`).Scan(&count, &version, &complete); err != nil {
		t.Fatal(err)
	}
	if !complete || count != 1 || version != "4096" {
		t.Fatalf("got %d rows, version %s, complete %t, want only complete version 4096", count, version, complete)
	}
	if err := tx.QueryRow(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables WHERE relname='advisory_findings'`).Scan(&reads); err != nil {
		t.Fatal(err)
	}
	if reads > 16 {
		t.Fatalf("read %d finding rows for one current version", reads)
	}
}

func TestUnavailableRefreshKeepsAllVersionsFromLastPositive(t *testing.T) {
	t.Parallel()
	f := newResolutionFixture(t, "mac")
	f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
	f.refresh(map[string]string{"8.11.0": "", "8.11.1": ""}, f.at("mac", "8.11.0"), f.at("mac", "8.11.1"))
	if _, err := f.service.persistAndPrune(f.ctx, []currentPackage{f.at("mac", "8.12.0")}, time.Time{}, ProviderResult{State: ProviderUnavailable}); err != nil {
		t.Fatal(err)
	}
	var versions []string
	var incomplete bool
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, openfindings.Evidence+`
		SELECT array_agg(installed_version ORDER BY installed_version),bool_and(incomplete)
		FROM open_findings WHERE advisory_id='OSV-A'`).Scan(&versions, &incomplete); err != nil {
		t.Fatal(err)
	}
	if !incomplete || !slices.Equal(versions, []string{"8.11.0", "8.11.1"}) {
		t.Fatalf("versions %v, incomplete %t, want only the two versions from the last positive refresh, both incomplete", versions, incomplete)
	}
}

func TestPackageFindingsCountGroupAndFleetAcceptancesOnce(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	const advisory = "CVE-2099-4567"
	member, _ := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "member", "8.10.1")
	other, _ := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "other", "8.10.1")
	for _, device := range []string{member, other} {
		seedOpenDetection(ctx, t, h, device, advisory, "high", time.Now().Add(-time.Hour))
	}
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `WITH created AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES(gen_random_uuid(),'sample',1,$1,now(),now()) RETURNING id
	), revision AS (
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'sample',sha256(uuid_send(id)),$1,now() FROM created RETURNING group_id
	), member AS (
		INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id)
		SELECT group_id,1,$2 FROM revision RETURNING group_id
	)
	INSERT INTO advisory_risk_acceptances(id,advisory_id,group_id,reason,accepted_at,expires_at)
	SELECT gen_random_uuid(),$3,group_id,'group',now(),now()+interval '1 hour' FROM member`, owner.UserID, member, advisory); err != nil {
		t.Fatal(err)
	}
	check := func(want uint64) {
		t.Helper()
		page, err := NewReadService(h.ApplicationPool(), 10).PackageFindings(ctx, owner)
		if err != nil || len(page.Items) != 1 || page.Items[0].AffectedDevices != 2 || page.Items[0].AcceptedDevices != want {
			t.Fatalf("got %+v, %v, want %d of two devices accepted", page, err, want)
		}
	}
	check(1)
	if _, err := db.Exec(ctx, `INSERT INTO advisory_risk_acceptances(id,advisory_id,reason,accepted_at,expires_at)
		VALUES(gen_random_uuid(),$1,'fleet',now(),now()+interval '1 hour')`, advisory); err != nil {
		t.Fatal(err)
	}
	check(2)
}
