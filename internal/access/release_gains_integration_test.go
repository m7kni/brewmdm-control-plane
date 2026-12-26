package access

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestApplyReleaseGainsRechecksAfterWaitingForAnotherNode(t *testing.T) {
	t.Parallel()
	h := startAccessLifecycleCompleteSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(t.Context()) }()
	if _, err := writer.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.access.release-gains',0))`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ApplyReleaseGains(ctx, h.ApplicationPool()) }()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, writer.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("startup crossed the release lock: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := writer.Exec(ctx, `INSERT INTO access_release_gains(release,gains,applied_at) VALUES ('10','[]',now())`); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrNewerAccessRelease) {
		t.Fatalf("startup missed a marker committed while waiting: %v", err)
	}
}

type releaseFixture struct {
	*provisioningFixture
	member   auth.Session
	identity uuid.UUID
	winner   string
}

// Seed the persisted release B state, without calling any sync or mapping writer.
func newReleaseFixture(t *testing.T) *releaseFixture {
	t.Helper()
	f := &releaseFixture{provisioningFixture: newProvisioningFixture(t), identity: uuid.New()}
	f.ctx = t.Context()
	f.member = seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `UPDATE access_assignments SET role_source='scim' WHERE user_id=$1 RETURNING id::text`, f.member.UserID).Scan(&f.winner); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO scim_identities(id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
 SELECT $1,connection_id,'fixture-member','fixture-user',user_id,id,issuer,subject,true,now(),now() FROM oidc_identities WHERE user_id=$2`, f.identity, f.member.UserID)
	f.mapRole("winner", "admin", false)
	f.mapRole("empty", "auditor", true)
	return f
}

func (f *releaseFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *releaseFixture) mapRole(key, role string, limited bool) {
	f.t.Helper()
	f.exec(`INSERT INTO scim_groups(connection_id,external_group_id,display_name,created_at,updated_at) VALUES ($1,$2,$2,now(),now())`, f.conn, key)
	f.exec(`INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at,limited) VALUES ($1,$2,$3,$4,now(),now(),$5)`, f.conn, key, role, f.owner.UserID, limited)
	f.exec(`INSERT INTO scim_group_memberships(connection_id,external_group_id,scim_identity_id,created_at) VALUES ($1,$2,$3,now())`, f.conn, key, f.identity)
}

func (f *releaseFixture) read() ReleaseGainsView {
	f.t.Helper()
	view, err := f.service.ReleaseGains(f.ctx, f.owner)
	if err != nil || len(view.Releases) != 2 || view.Releases[0].Release != "09" || view.Releases[0].RecordedAt == nil || view.Releases[1].Release != "10" || view.Releases[1].RecordedAt != nil {
		f.t.Fatalf("release gains: %+v, %v", view, err)
	}
	return view
}

func (f *releaseFixture) checkUpgrade(events int) ReleaseGainsView {
	f.t.Helper()
	view := f.read()
	gains := view.Releases[0].Gains
	if len(gains) != 1 || gains[0].UserID != f.member.UserID || len(gains[0].Assignments) != 1 {
		f.t.Fatalf("expected just the new directory role: %+v", gains)
	}
	auditor := gains[0].Assignments[0]
	if auditor.Role != authz.Auditor || auditor.Source == nil || *auditor.Source != "scim" || auditor.Scope.Kind != "groups" || auditor.Scope.DeviceGroupIDs == nil || len(auditor.Scope.DeviceGroupIDs) != 0 {
		f.t.Fatalf("wrong addition: %+v", auditor)
	}
	var ok bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM access_release_gains)=1
 AND (SELECT count(*) FROM audit_events WHERE event_type='access.release.gains')=$1
 AND (SELECT count(*) FROM access_assignments WHERE user_id=$2)=2
 AND EXISTS(SELECT FROM access_assignments WHERE user_id=$2 AND id=$3 AND role='admin' AND role_source='scim' AND NOT limited)
 AND EXISTS(SELECT FROM access_assignments WHERE user_id=$2 AND id=$4 AND role='auditor' AND role_source='scim' AND limited)
 AND NOT EXISTS(SELECT FROM access_assignment_groups WHERE assignment_id=$4)
 AND NOT EXISTS(SELECT FROM audit_events WHERE event_type='access.release.gains' AND
 (occurred_at<>$5 OR data<>jsonb_build_object('release','09','gains',jsonb_build_array(jsonb_build_object('userId',$2::uuid,'addedRoles',ARRAY['auditor'])))))`, events, f.member.UserID, f.winner, auditor.ID, view.Releases[0].RecordedAt).Scan(&ok); err != nil || !ok {
		f.t.Fatalf("assignments, marker or audit mismatch: %+v, %v", view, err)
	}
	return view
}

func TestReleaseGainsConcurrentStartsAndRetention(t *testing.T) {
	t.Parallel()
	f := newReleaseFixture(t)
	pool := f.h.ApplicationPool()
	testdb.RaceTwoNodes(f.ctx, t, f.h, pool, "access_release_gains", func(ctx context.Context, _ int, p *pgxpool.Pool) (struct{}, error) {
		return struct{}{}, ApplyReleaseGains(ctx, p)
	})
	original := f.checkUpgrade(1)
	restart := func(events int) {
		t.Helper()
		if err := ApplyReleaseGains(f.ctx, pool); err != nil {
			t.Fatal(err)
		}
		if got := f.checkUpgrade(events); !reflect.DeepEqual(got, original) {
			t.Fatalf("restart changed recorded gains: %+v", got)
		}
	}
	restart(1)
	restart(1)
	f.exec(`UPDATE outbox_events SET delivered_at=clock_timestamp() WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type='access.release.gains')`)
	deleted, err := retentiondb.New(pool).DeleteExpiredDeliveredAuditEvents(f.ctx, retentiondb.DeleteExpiredDeliveredAuditEventsParams{CutoffAt: pgtype.Timestamptz{Time: original.Releases[0].RecordedAt.Add(time.Hour), Valid: true}, BatchSize: 10})
	if err != nil || deleted != 1 {
		t.Fatalf("audit retention deleted %d: %v", deleted, err)
	}
	restart(0)
}

func TestReleaseGainsRollsBackBeforeMarker(t *testing.T) {
	t.Parallel()
	f := newReleaseFixture(t)
	if _, err := f.h.AdminPool().Exec(f.ctx, `CREATE FUNCTION fail_release_marker() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF (SELECT count(*) FROM access_assignments WHERE role_source='scim')=2 AND EXISTS (SELECT FROM audit_events WHERE event_type='access.release.gains') THEN
 RAISE EXCEPTION 'injected marker failure';
 END IF;
 RETURN NEW;
 END $$;
 CREATE TRIGGER fail_marker BEFORE INSERT ON access_release_gains FOR EACH ROW EXECUTE FUNCTION fail_release_marker()`); err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	var fault *pgconn.PgError
	if err := ApplyReleaseGains(f.ctx, pool); !errors.As(err, &fault) || fault.Message != "injected marker failure" {
		t.Fatalf("did not reach marker after assignments and audit: %v", err)
	}
	var unchanged bool
	if err := pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT FROM access_release_gains)
 AND NOT EXISTS(SELECT FROM audit_events WHERE event_type='access.release.gains')
 AND (SELECT array_agg(id::text) FROM access_assignments WHERE user_id=$1)=ARRAY[$2::text]
 AND EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role='admin')`, f.member.UserID, f.winner).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("failed upgrade left partial state: %v", err)
	}
	if _, err := f.h.AdminPool().Exec(f.ctx, `DROP TRIGGER fail_marker ON access_release_gains`); err != nil {
		t.Fatal(err)
	}
	if err := ApplyReleaseGains(f.ctx, pool); err != nil {
		t.Fatal(err)
	}
	f.checkUpgrade(1)
}

// Frozen release B startup transaction. Keep the lock and the separate
// read-committed statement independent of the upgrading binary's code.
func releaseBStartup(ctx context.Context, pool *pgxpool.Pool) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.access.release-gains',0))`); err != nil {
			return err
		}
		var newer bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_release_gains WHERE release COLLATE "C" > '08')`).Scan(&newer); err != nil {
			return err
		}
		if newer {
			return ErrNewerAccessRelease
		}
		return nil
	})
}

func TestReleaseGainsFencesWaitingAndFreshReleaseB(t *testing.T) {
	t.Parallel()
	f := newReleaseFixture(t)
	pool := f.h.ApplicationPool()
	if err := releaseBStartup(f.ctx, pool); err != nil {
		t.Fatalf("before upgrade: %v", err)
	}
	testdb.RaceTwoNodes(f.ctx, t, f.h, pool, "access_release_gains", func(ctx context.Context, node int, p *pgxpool.Pool) (bool, error) {
		if node == 0 {
			return false, ApplyReleaseGains(ctx, p)
		}
		// Do not start the older node until 09 holds the advisory lock and
		// has reached the gated marker insert. The harness waits for both.
		for {
			var inserting bool
			if err := p.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE relation='access_release_gains'::regclass AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND mode='RowExclusiveLock' AND NOT granted)`).Scan(&inserting); err != nil {
				return false, err
			}
			if inserting {
				break
			}
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
		}
		err := releaseBStartup(ctx, p)
		if !errors.Is(err, ErrNewerAccessRelease) {
			return false, errors.New("waiting release B did not refuse startup")
		}
		return true, nil
	})
	original := f.checkUpgrade(1)
	if err := releaseBStartup(f.ctx, pool); !errors.Is(err, ErrNewerAccessRelease) {
		t.Fatalf("fresh release B: %v", err)
	}
	if err := ApplyReleaseGains(f.ctx, pool); err != nil {
		t.Fatal(err)
	}
	if got := f.checkUpgrade(1); !reflect.DeepEqual(original, got) {
		t.Fatalf("restart after overlap changed gains: %+v", got)
	}
}

func TestReleaseGainsOnlyRecordsNewRolesAndProjectsAdminAccess(t *testing.T) {
	t.Parallel()
	f := newReleaseFixture(t)
	ctx, h := f.ctx, f.h
	pool := h.ApplicationPool()
	direct := seedLifecycleSession(ctx, t, h, authz.Admin)
	f.agentUse(direct.UserID)
	_, expired := f.agentUse(direct.UserID)
	f.exec(`UPDATE api_tokens SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1`, expired.AgentGrant.TokenID)
	groups := []string{seedScopeGroup(ctx, t, h, f.owner.UserID), seedScopeGroup(ctx, t, h, f.owner.UserID)}
	slices.Sort(groups)
	for i, key := range []string{"office", "lab", "duplicate"} {
		f.mapRole(key, "operator", true)
		f.exec(`INSERT INTO access_mapping_groups(connection_id,external_group_id,group_id) VALUES ($1,$2,$3)`, f.conn, key, groups[i%2])
	}
	if err := ApplyReleaseGains(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, caller := range []auth.Session{{}, direct, f.member} {
		if _, err := f.service.ReleaseGains(ctx, caller); !errors.Is(err, ErrForbidden) {
			t.Fatalf("non-Owner read: %v", err)
		}
	}
	view := f.read()
	gains := view.Releases[0].Gains
	if len(gains) != 1 || gains[0].UserID != f.member.UserID || len(gains[0].Assignments) != 2 {
		t.Fatalf("unexpected additions: %+v", gains)
	}
	auditor, operator := gains[0].Assignments[0], gains[0].Assignments[1]
	if auditor.Role != authz.Auditor || operator.Role != authz.Operator || auditor.Source == nil || *auditor.Source != "scim" || operator.Source == nil || *operator.Source != "scim" || auditor.ID == operator.ID || uuid.Validate(operator.ID) != nil {
		t.Fatalf("wrong roles: %+v", gains)
	}
	if raw, err := json.Marshal(auditor.Scope); err != nil || string(raw) != `{"kind":"groups","deviceGroupIds":[]}` {
		t.Fatalf("empty scope: %s, %v", raw, err)
	}
	if operator.Scope.Kind != "groups" || operator.Scope.DeviceGroupIDs == nil || !slices.Equal(operator.Scope.DeviceGroupIDs, groups) {
		t.Fatalf("operator group union: %+v", operator.Scope)
	}
	expected := map[string]int{direct.UserID: 1, f.member.UserID: 0}
	for _, gain := range view.Releases[1].Gains {
		count, ok := expected[gain.UserID]
		if !ok || gain.AgentCredentialCount == nil || *gain.AgentCredentialCount != count || len(gain.Assignments) != 1 || gain.Assignments[0].Role != authz.Admin || len(gain.AddedCapabilities) != 14 || !slices.Contains(gain.AddedCapabilities, authz.PolicyActivate) || !slices.Contains(gain.AddedCapabilities, authz.ApproveDeviceEnrollment) {
			t.Fatalf("unexpected Admin projection: %+v", gain)
		}
		delete(expected, gain.UserID)
	}
	if len(expected) != 0 || authz.Preset(authz.Admin).Has(authz.PolicyActivate) {
		t.Fatal("missing Admin projection or rights granted early")
	}
	before := displayed(ctx, t, f.service, f.member.UserID)
	if len(before.Assignments) != 3 || !slices.ContainsFunc(before.Assignments, func(a Assignment) bool { return reflect.DeepEqual(a, operator) }) {
		t.Fatalf("recorded operator was not granted: %+v", before)
	}
	f.mapRole("fleet", "operator", false)
	if got := f.read(); !reflect.DeepEqual(view, got) {
		t.Fatal("reading projected gains rewrote the recorded upgrade")
	}
	if got := displayed(ctx, t, f.service, f.member.UserID); !reflect.DeepEqual(got, before) {
		t.Fatalf("reading projected gains changed live assignments: %+v", got)
	}
	f.exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.owner.UserID)
	if _, err := f.service.ReleaseGains(ctx, f.owner); !errors.Is(err, ErrForbidden) {
		t.Fatalf("former Owner read: %v", err)
	}
}

func TestReleaseGainsFleetWinsOnlyForTheSameRole(t *testing.T) {
	t.Parallel()
	f := newReleaseFixture(t)
	f.mapRole("lab", "operator", true)
	f.mapRole("fleet", "operator", false)
	if err := ApplyReleaseGains(f.ctx, f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	gains := f.read().Releases[0].Gains
	if len(gains) != 1 || len(gains[0].Assignments) != 2 {
		t.Fatalf("additions: %+v", gains)
	}
	limited, fleet := gains[0].Assignments[0], gains[0].Assignments[1]
	if limited.Role != authz.Auditor || limited.Scope.Kind != "groups" || fleet.Role != authz.Operator || fleet.Scope.Kind != "fleet" || fleet.Scope.DeviceGroupIDs != nil {
		t.Fatalf("fleet mapping escaped its role: %+v", gains)
	}
}
