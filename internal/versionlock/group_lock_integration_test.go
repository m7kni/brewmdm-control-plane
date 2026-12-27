package versionlock

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A group lock is set, replayed, replaced, refused when stale and withdrawn
// in real PostgreSQL, each change audited, and drift compares each active
// member against the one manifest its current groups resolve to.
func TestGroupLockAssignmentDriftAndAudit(t *testing.T) {
	source, err := schema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	pool, admin := h.ApplicationPool(), h.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed group lock fixture: %v", err)
		}
	}
	owner, ownerSession, auditor, auditorSession, brewfile := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active'),($2,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE id WHEN $1 THEN 'owner' ELSE 'auditor' END,false FROM person`, owner, auditor)
	for i, row := range []struct{ session, user uuid.UUID }{{ownerSession, owner}, {auditorSession, auditor}} {
		token, csrf := sha256.Sum256([]byte{'t', byte(i)}), sha256.Sum256([]byte{'c', byte(i)})
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
			VALUES($1,$2,'general',$3,$4,now(),now(),now()+interval '15 minutes',now()+interval '1 hour')`, row.session, row.user, token[:], csrf[:])
		testdb.SignIn(ctx, t, admin, row.session)
	}
	exec(`INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'Group lock fixture','{}',$2,$3,now(),now())`,
		brewfile, bytesOf(0xaa), owner)
	// Fixed ids keep the member order and the lowest-group attribution readable.
	first := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	second := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	revoked := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	for _, id := range []uuid.UUID{first, second, revoked} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix)
			VALUES($1,$3,'test','active',$2,1,now(),'macos','/opt/homebrew')`, id, owner, "Group lock fixture "+id.String())
	}
	exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, revoked)
	groupA := uuid.MustParse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	groupB := uuid.MustParse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
	seedGroup := func(group uuid.UUID, name string, members ...uuid.UUID) {
		t.Helper()
		digest := sha256.Sum256([]byte(name))
		if err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,now(),now())`, group, name, owner); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,now())`, group, name, digest[:], owner); err != nil {
				return err
			}
			for _, member := range members {
				if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, member); err != nil {
					return err
				}
			}
			_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, group)
			return err
		}); err != nil {
			t.Fatalf("seed group %s: %v", name, err)
		}
	}
	seedGroup(groupA, "Group A", first, second, revoked)
	seedGroup(groupB, "Group B", second)

	raw, err := os.ReadFile("testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(pool)
	oldManifest, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: owner.String(), Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	manifest.ManifestID, manifest.Formulae[0].Version = uuid.NewString(), "9.9.9"
	newManifest, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: owner.String(), Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	m1, m2 := oldManifest.Digest, newManifest.Digest

	session := auth.Session{ID: ownerSession.String(), UserID: owner.String(), Scope: auth.GeneralSession}
	set := func(group uuid.UUID, digest *string, expected uint64) (GroupLockChange, error) {
		t.Helper()
		return service.SetGroupLock(ctx, session, group.String(), digest, expected)
	}
	want := func(got GroupLockChange, err error, revision uint64, digest *string, changed bool) {
		t.Helper()
		if err != nil || got.Revision != revision || got.Changed != changed || (got.ManifestDigest == nil) != (digest == nil) || digest != nil && *got.ManifestDigest != *digest {
			t.Fatalf("group lock = %+v, %v; want revision %d digest %v changed %t", got, err, revision, digest, changed)
		}
	}
	visibility := NewVisibilityService(pool, 200)
	driftBy := func() map[string]DriftVisibility {
		t.Helper()
		items, err := visibility.Drift(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		endpoints := map[string]DriftVisibility{}
		for _, item := range items {
			if item.EffectiveRevision != nil {
				t.Errorf("group-lock drift row claims a signed revision: %+v", item)
			}
			if prior, seen := endpoints[item.EndpointID]; seen && (prior.ManifestDigest != item.ManifestDigest || *prior.GroupID != *item.GroupID) {
				t.Errorf("endpoint %s compared against two locks", item.EndpointID)
			}
			endpoints[item.EndpointID] = item
		}
		return endpoints
	}
	wantDrift := func(expected map[uuid.UUID][2]string) {
		t.Helper()
		got := driftBy()
		if len(got) != len(expected) {
			t.Fatalf("drift covers %d endpoints, want %d: %+v", len(got), len(expected), got)
		}
		for endpoint, lock := range expected {
			item, ok := got[endpoint.String()]
			if !ok || item.GroupID == nil || *item.GroupID != lock[0] || item.ManifestDigest != lock[1] {
				t.Fatalf("endpoint %s drift = %+v, want group %s manifest %s", endpoint, item, lock[0], lock[1])
			}
		}
	}

	projection := func(endpoint uuid.UUID, expected GroupProjection, wantErr error) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			got, err := ResolveGroupProjection(ctx, tx, endpoint)
			if !errors.Is(err, wantErr) || got != expected {
				t.Errorf("projection for %s = %+v, %v; want %+v, %v", endpoint, got, err, expected, wantErr)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	assigned := GroupProjection{State: GroupAssigned, ManifestDigest: m1, SnapshotID: manifest.Snapshot.ID}
	// Nothing is locked yet: no drift, and withdrawing nothing changes nothing.
	wantDrift(nil)
	projection(first, GroupProjection{State: GroupNone}, nil)
	projection(revoked, GroupProjection{}, ErrUnavailable)
	projection(uuid.New(), GroupProjection{}, ErrUnavailable)
	got, err := set(groupA, nil, 0)
	want(got, err, 0, nil, false)

	// Refusals before any write.
	if _, err := service.SetGroupLock(ctx, auth.Session{ID: auditorSession.String(), UserID: auditor.String(), Scope: auth.GeneralSession}, groupA.String(), &m1, 0); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor set a group lock: %v", err)
	}
	if _, err := set(uuid.New(), &m1, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown group: %v", err)
	}
	unknown := "cc" + m1[2:]
	if _, err := set(groupA, &unknown, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown manifest: %v", err)
	}

	// Set, then replay: the replay is a no-op even with the old revision.
	got, err = set(groupA, &m1, 0)
	want(got, err, 1, &m1, true)
	got, err = set(groupA, &m1, 0)
	want(got, err, 1, &m1, false)
	if _, err := set(groupA, &m2, 0); !errors.Is(err, ErrGroupLockChanged) {
		t.Fatalf("change from a stale revision: %v", err)
	}
	// The revoked member is not compared.
	wantDrift(map[uuid.UUID][2]string{first: {groupA.String(), m1}, second: {groupA.String(), m1}})

	// A second group with a different manifest is a conflict for the shared
	// member, which then compares against nothing.
	got, err = set(groupB, &m2, 0)
	want(got, err, 1, &m2, true)
	wantDrift(map[uuid.UUID][2]string{first: {groupA.String(), m1}})
	projection(first, assigned, nil)
	projection(second, GroupProjection{State: GroupConflict}, nil)
	// A conflicting contributor still needs trustworthy immutable coordinates.
	exec(`UPDATE version_lock_manifests SET source_digest=$2 WHERE manifest_digest=decode($1,'hex')`, m2, bytesOf(0xbb))
	projection(second, GroupProjection{}, ErrUnavailable)
	exec(`UPDATE version_lock_manifests SET source_digest=$2 WHERE manifest_digest=decode($1,'hex')`, m2, bytesOf(0xaa))
	locks, err := visibility.GroupLocks(ctx, session)
	if err != nil || len(locks) != 2 || locks[0].GroupID != groupA.String() || locks[0].Members != 2 || locks[0].Conflicts != 1 ||
		locks[1].GroupID != groupB.String() || locks[1].Members != 1 || locks[1].Conflicts != 1 || locks[1].Revision != 1 || *locks[1].ManifestDigest != m2 || locks[1].SourceStale {
		t.Fatalf("group locks with a conflict = %+v, %v", locks, err)
	}

	// Replacing group B's manifest with group A's coalesces: one manifest,
	// attributed to the lowest group id.
	got, err = set(groupB, &m1, 1)
	want(got, err, 2, &m1, true)
	wantDrift(map[uuid.UUID][2]string{first: {groupA.String(), m1}, second: {groupA.String(), m1}})

	projection(second, assigned, nil)

	// Withdrawing group A leaves the shared member on group B, and a second
	// withdrawal changes nothing.
	got, err = set(groupA, nil, 1)
	want(got, err, 2, nil, true)
	got, err = set(groupA, nil, 0)
	want(got, err, 2, nil, false)
	wantDrift(map[uuid.UUID][2]string{second: {groupB.String(), m1}})

	projection(first, GroupProjection{State: GroupNone}, nil)
	projection(second, assigned, nil)

	// After the Brewfile changes, a new lock to its old manifest is refused,
	// but the lock in place stays, is shown as stale and still drives drift.
	exec(`UPDATE brewfiles SET source_digest=$2 WHERE id=$1`, brewfile, bytesOf(0xbb))
	if _, err := set(groupA, &m1, 2); !errors.Is(err, ErrStaleSource) {
		t.Fatalf("stale manifest: %v", err)
	}
	locks, err = visibility.GroupLocks(ctx, session)
	if err != nil || len(locks) != 2 || locks[0].ManifestDigest != nil || locks[0].Revision != 2 || locks[0].SourceStale || locks[0].Conflicts != 0 || !locks[1].SourceStale || locks[1].Conflicts != 0 {
		t.Fatalf("group locks after a Brewfile edit = %+v, %v", locks, err)
	}
	wantDrift(map[uuid.UUID][2]string{second: {groupB.String(), m1}})

	// The lock in place is still what the Mac is told, unless its immutable
	// evidence is corrupt.
	projection(second, assigned, nil)
	projection(first, GroupProjection{State: GroupNone}, nil)
	exec(`UPDATE version_lock_manifests SET source_digest=$2 WHERE manifest_digest=decode($1,'hex')`, m1, bytesOf(0xbb))
	projection(second, GroupProjection{}, ErrUnavailable)
	exec(`UPDATE version_lock_manifests SET source_digest=$2 WHERE manifest_digest=decode($1,'hex')`, m1, bytesOf(0xaa))
	exec(`UPDATE brewfiles SET source_digest=$2 WHERE id=$1`, brewfile, bytesOf(0xaa))
	projection(second, assigned, nil)

	// Each change, and only each change, is audited against its group.
	rows, err := admin.Query(ctx, `SELECT event_type,subject_id,actor_user_id,data FROM audit_events
		WHERE event_type LIKE 'version-lock.group-lock.%' ORDER BY occurred_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		kind    string
		subject uuid.UUID
		data    map[string]any
	}
	var events []event
	for rows.Next() {
		var item event
		var actor uuid.UUID
		var data []byte
		if err := rows.Scan(&item.kind, &item.subject, &actor, &data); err != nil || actor != owner || json.Unmarshal(data, &item.data) != nil {
			t.Fatalf("audit row: %v actor=%s", err, actor)
		}
		events = append(events, item)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	wantEvents := []struct {
		kind            string
		group           uuid.UUID
		manifest, prior string
	}{
		{"version-lock.group-lock.set", groupA, m1, ""},
		{"version-lock.group-lock.set", groupB, m2, ""},
		{"version-lock.group-lock.set", groupB, m1, m2},
		{"version-lock.group-lock.withdrawn", groupA, m1, ""},
	}
	if len(events) != len(wantEvents) {
		t.Fatalf("audited %d group lock changes, want %d: %+v", len(events), len(wantEvents), events)
	}
	for i, expected := range wantEvents {
		got := events[i]
		prior, _ := got.data["previousManifestDigest"].(string)
		if got.kind != expected.kind || got.subject != expected.group || got.data["groupId"] != expected.group.String() || got.data["manifestDigest"] != expected.manifest ||
			prior != expected.prior || got.data["sessionId"] != ownerSession.String() || got.data["agentCredentialId"] != nil {
			t.Errorf("audit %d = %+v, want %+v", i, got, expected)
		}
	}
}

func bytesOf(value byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = value
	}
	return out
}
