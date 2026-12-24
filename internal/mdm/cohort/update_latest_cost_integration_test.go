package cohort

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// countingTx counts the statements a device reader issues on the transaction it
// is handed. Embedding keeps every other method of the transaction as it was.
type countingTx struct {
	pgx.Tx
	count *atomic.Int64
}

func (c countingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	c.count.Add(1)
	return c.Tx.Query(ctx, sql, args...)
}

func (c countingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	c.count.Add(1)
	return c.Tx.QueryRow(ctx, sql, args...)
}

func (c countingTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	c.count.Add(1)
	return c.Tx.Exec(ctx, sql, args...)
}

// narrowSource is the counted source when the service offers the narrower
// reads; plainSource when it only has LatestDevices. Choosing at run time keeps
// this test compiling against a tree without the narrower reads, so the same
// measurement runs on both.
type plainSource struct {
	inner softwareupdate.LatestDeviceSource
	count *atomic.Int64
}

func (p plainSource) LatestDevices(ctx context.Context, tx pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	return p.inner.LatestDevices(ctx, countingTx{tx, p.count})
}

type narrowSource struct {
	plainSource
	narrow interface {
		LatestDevicesComplete(context.Context, pgx.Tx) (bool, error)
		LatestRoleDevices(context.Context, pgx.Tx, string) ([]softwareupdate.LatestDevice, bool, error)
	}
}

func (n narrowSource) LatestDevicesComplete(ctx context.Context, tx pgx.Tx) (bool, error) {
	return n.narrow.LatestDevicesComplete(ctx, countingTx{tx, n.count})
}

func (n narrowSource) LatestRoleDevices(ctx context.Context, tx pgx.Tx, role string) ([]softwareupdate.LatestDevice, bool, error) {
	return n.narrow.LatestRoleDevices(ctx, countingTx{tx, n.count}, role)
}

func countedSource(inner softwareupdate.LatestDeviceSource, count *atomic.Int64) softwareupdate.LatestDeviceSource {
	plain := plainSource{inner: inner, count: count}
	if narrow, ok := inner.(interface {
		LatestDevicesComplete(context.Context, pgx.Tx) (bool, error)
		LatestRoleDevices(context.Context, pgx.Tx, string) ([]softwareupdate.LatestDevice, bool, error)
	}); ok {
		return narrowSource{plainSource: plain, narrow: narrow}
	}
	return plain
}

// latestFleetSize is the target bound of the cohort limits file: the largest
// fleet an enforce-latest call is asked to resolve.
const latestFleetSize = 10000

// seedLatestFleet adds count managed Macs, alternating laptop and server, each
// with the full lineage a role lookup reads (device, enrolment, issued rights,
// SCEP identity, issuance receipt, role annotation), in set-based statements.
func seedLatestFleet(t *testing.T, h *testdb.Harness, count int, actor string) {
	t.Helper()
	ctx := t.Context()
	statements := []string{
		`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation)SELECT 'cost-'||i,'macos','Mac',md5('g'||i)::uuid FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)SELECT md5('e'||i)::uuid,'cost-'||i,'cost-'||i,'device','com.apple.mgmt.synthetic','magic','aa',true,1 FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)SELECT md5('e'||i)::uuid,8191 FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_scep_challenges(digest,expires_at)SELECT sha256(('d'||i)::bytea),clock_timestamp()+interval '1 hour' FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask)SELECT sha256(('d'||i)::bytea),8191 FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)SELECT sha256(('c'||i)::bytea),sha256(('c'||i)::bytea),clock_timestamp()+interval '1 year','cost-'||i FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256)SELECT sha256(('c'||i)::bytea),sha256(('d'||i)::bytea) FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)SELECT md5('r'||i)::uuid,sha256(('d'||i)::bytea),$2::uuid,sha256(('d'||i)::bytea),sha256(('d'||i)::bytea),md5('p'||i)::uuid,md5('m'||i)::uuid,md5('s'||i)::uuid,sha256(('d'||i)::bytea),8191,now(),now()+interval '15 minutes' FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)SELECT 'cost-'||i,sha256(('c'||i)::bytea) FROM generate_series(1,$1) i`,
		`INSERT INTO mdm_cohort_profile_roles(issuance_id,role,actor_user_id,session_id,annotated_at)SELECT md5('r'||i)::uuid,CASE WHEN i%2=0 THEN 'laptop' ELSE 'server' END,$2::uuid,md5('x'||i)::uuid,clock_timestamp() FROM generate_series(1,$1) i`,
	}
	for _, statement := range statements {
		args := []any{count}
		if strings.Contains(statement, "$2") {
			args = append(args, actor)
		}
		if _, err := h.AdminPool().Exec(ctx, statement, args...); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

// The cost of an enforce-latest re-resolution on a full-size fleet. Every device
// has a batched role lookup and, for the cohort being stored, a batched facts read; none is read
// for a cohort that is not being stored, and no effective policy revision is
// read at all (its bytes were the source of a 503 on a large fleet). The test
// pins the statement count and the cohort's wall time against the operation
// timeout and reports both.
func TestLatestResolveCostOnATenThousandDeviceFleet(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	owner := cohortSession(t, h, "owner")
	seedStart := time.Now()
	seedLatestFleet(t, h, latestFleetSize, owner.UserID)
	t.Logf("seeded %d devices in %s", latestFleetSize, time.Since(seedStart).Round(time.Millisecond))

	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := uuid.New()
	if _, err = h.AdminPool().Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at)VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp())`, snapshot, raw, softwareupdate.CatalogueURL); err != nil {
		t.Fatal(err)
	}
	if _, err = h.AdminPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_attempt_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),next_attempt_at=(SELECT fetched_at+interval '24 hours' FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_error_code=NULL`, snapshot); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	intent := softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}
	macRoles := []string{"laptop", "server"}
	for _, role := range macRoles {
		if err = softwareupdate.SetLatestIntent(ctx, tx, role, intent, uuid.Nil, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	var statements atomic.Int64
	owned, err := softwareupdate.NewLatestOwner(h.ApplicationPool(), countedSource(service, &statements))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	result, err := owned.Resolve(ctx, owner, softwareupdate.LatestResolveRequest{})
	elapsed := time.Since(start)
	if err != nil || len(result.Roles) != len(macRoles) {
		t.Fatalf("resolve = %+v (%v)", result, err)
	}
	for _, item := range result.Roles {
		if item.Outcome != softwareupdate.LatestOutcomeCommitted || item.Error != "" {
			t.Fatalf("a cohort of %d devices was not resolved within its operation timeout: %+v", latestFleetSize, item)
		}
		if got := len(item.HeldDevices); got != latestFleetSize/len(macRoles) {
			t.Fatalf("%s held %d devices without status, want %d", item.Role, got, latestFleetSize/len(macRoles))
		}
	}
	got := statements.Load()
	// Allow one completeness count, then per cohort one ID query, at most
	// twenty role windows and ten facts windows for the selected 5,000 Macs.
	want := int64(1 + len(macRoles)*(1+20+10))
	t.Logf("resolve of %d devices: %d device-read statements (%.2f per device), %s wall", latestFleetSize, got, float64(got)/latestFleetSize, elapsed.Round(time.Millisecond))
	if got > want {
		t.Fatalf("resolve of %d devices issued %d device-read statements, more than the %d it needs", latestFleetSize, got, want)
	}
}

func TestLatestViewWithoutIntentsReadsOnlyCompleteness(t *testing.T) {
	h := cohortDB(t)
	owner := cohortSession(t, h, "owner")
	seedLatestFleet(t, h, 8, owner.UserID)
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	var statements atomic.Int64
	owned, err := softwareupdate.NewLatestOwner(h.ApplicationPool(), countedSource(service, &statements))
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []uint64{8, 7} {
		service.limits.Targets = limit
		statements.Store(0)
		view, err := owned.View(t.Context(), owner)
		if err != nil || view.Complete != (limit == 8) || len(view.Roles) != len(softwareupdate.LatestRoles) {
			t.Fatalf("limit %d: view = %+v, err = %v", limit, view, err)
		}
		for i, entry := range view.Roles {
			if entry.Role != softwareupdate.LatestRoles[i] || entry.Intent != nil || entry.Preview != nil {
				t.Fatalf("unexpected unconfigured role: %+v", entry)
			}
		}
		if got := statements.Load(); got != 1 {
			t.Errorf("limit %d: no intents, got %d device statements, want one completeness check", limit, got)
		}
	}
}
