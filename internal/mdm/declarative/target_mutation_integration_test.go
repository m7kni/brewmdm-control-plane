package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func waitMutationLock(ctx context.Context, t *testing.T, h *testdb.Harness, done <-chan error, queryPattern string) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE $1)`, queryPattern).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("mutation bypassed transaction-entry lock: %v", err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("mutation never reached expected prefix wait")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDirectTargetMutationsWaitAndRereadPhysicalTransition(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"Save", "existing Save", "Assign", "Enable"} {
		t.Run(operation, func(t *testing.T) {
			ctx, h, _, id := statusEngine(t)
			engine := NewPostgresEngine(h.ApplicationPool(), true)
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			// A user enrollment shares this physical target. Custody must include every
			// sibling, even when only the device enrollment is the requested assignment.
			userID := uuid.New()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('target-user','declarative-engine')`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,'declarative-engine:target-user','declarative-engine','target-user','user','topic','magic','aa',true,1,true)`, userID); err != nil {
				t.Fatal(err)
			}
			request := SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.direct-lock", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{id}}
			declaration, err := engine.Save(ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			if operation == "Assign" {
				if err := engine.Unassign(ctx, declaration, id); err != nil {
					t.Fatal(err)
				}
			}
			before := operatorEffects(t, operatorFixture{harness: h})
			held, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Rollback(ctx) }()
			if _, err := held.Exec(ctx, `UPDATE mdm_devices SET platform=NULL,model_family=NULL,os_version=NULL WHERE device_channel_id='declarative-engine'`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "Save":
					request.Identifier = "com.example.direct-lock-new"
					_, err = engine.Save(ctx, request)
				case "existing Save":
					request.DeclarationID = declaration
					request.Payload = []byte(`{"StandardConfigurations":[],"Predicate":"TRUEPREDICATE"}`)
					_, err = engine.Save(ctx, request)
				case "Assign":
					err = engine.Assign(ctx, declaration, id)
				case "Enable":
					err = engine.Enable(ctx, id, "direct-post-wait")
				}
				done <- err
			}()
			waitMutationLock(ctx, t, h, done, "%FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE%")
			requireOperatorEffectsUnchanged(t, operatorFixture{harness: h}, before)
			if err := held.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("unknown post-wait target authorized direct mutation")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			requireOperatorEffectsUnchanged(t, operatorFixture{harness: h}, before)
		})
	}
}

func TestTargetScopeRejectsForeignSavepointAndPreservesPrefix(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, h, id)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
	if err != nil {
		t.Fatal(err)
	}
	request := SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.legacy", Identifier: "com.brewmdm.profile." + uuid.NewString(), Payload: []byte(`{"ProfileURL":"https://mdm-assets.brewmdm.uk/mdm/v1/profiles/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}`), EnrolmentIDs: []uuid.UUID{id}}
	before := operatorEffects(t, operatorFixture{harness: h})
	if _, err := engine.SaveProfileRouteLegacyTx(ctx, tx, nil, request); !errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
		t.Fatalf("missing scope accepted: %v", err)
	}
	nested, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.SaveProfileRouteLegacyTx(ctx, nested, scope, request); !errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
		t.Fatalf("foreign savepoint transaction accepted outer scope: %v", err)
	}
	if err := nested.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	requireOperatorEffectsUnchanged(t, operatorFixture{harness: h}, before)
	if err := scope.Require(tx, []uuid.UUID{id}); err != nil {
		t.Fatal("savepoint rollback destroyed outer custody")
	}
	contender, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = contender.Rollback(ctx) }()
	acquired, err := mdmboundary.TryLockDeviceChannel(ctx, contender, "declarative-engine")
	if err != nil || acquired {
		t.Fatalf("savepoint rollback released outer channel prefix: acquired=%v err=%v", acquired, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	acquired, err = mdmboundary.TryLockDeviceChannel(ctx, contender, "declarative-engine")
	if err != nil || !acquired {
		t.Fatalf("rollback leaked prefix: acquired=%v err=%v", acquired, err)
	}
}

func TestExistingSaveRejectsAssignmentAddedAfterDiscovery(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	engine := NewPostgresEngine(f.harness.ApplicationPool(), true)
	request := SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.stable-target-set", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{f.enrolmentA}}
	id, err := engine.Save(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	held, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if err := mdmboundary.LockDeviceChannel(ctx, held, "operator-device-a"); err != nil {
		t.Fatal(err)
	}
	request.DeclarationID = id
	request.Payload = []byte(`{"StandardConfigurations":[],"Predicate":"TRUEPREDICATE"}`)
	done := make(chan error, 1)
	go func() { _, err := engine.Save(ctx, request); done <- err }()
	waitMutationLock(ctx, t, f.harness, done, "%pg_advisory_xact_lock%")
	if err := engine.Assign(ctx, id, f.enrolmentB); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, f)
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) {
			t.Fatalf("uncovered assignment error=%v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requireOperatorEffectsUnchanged(t, f, before)
	// A new explicit call discovers the new stable set. Reversed input and a
	// duplicate enrollment are harmless, never a late scope expansion.
	request.EnrolmentIDs = []uuid.UUID{f.enrolmentB, f.enrolmentA, f.enrolmentB}
	if _, err := engine.Save(ctx, request); err != nil {
		t.Fatalf("fresh stable reversed set refused: %v", err)
	}
}

// A set takes exactly the locks of the one-by-one scope, and in the same order,
// so a caller of either waits for the other and never deadlocks with it.
func TestTargetMutationSetTakesTheLocksOfTheScopeInOrder(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// In byte order this channel comes before the other two. A language's
	// order would put it last.
	enrolmentC := seedOperatorTarget(t, f.harness, "operator-device-C")
	// Every channel has the fixture's signer. The first channel also has the
	// last lineage, and the last channel the first one.
	lineages := make([][]byte, 3)
	for i, name := range []string{"synthetic-set-lineage-1", "synthetic-set-lineage-2", "synthetic-set-lineage-3"} {
		digest := sha256.Sum256([]byte(name))
		lineages[i] = digest[:]
	}
	slices.SortFunc(lineages, bytes.Compare)
	for i, certificate := range []struct {
		der     []byte
		channel string
	}{{[]byte("synthetic-set-certificate-b"), "operator-device-b"}, {declarativeSignerDER, "operator-device-a"}, {[]byte("synthetic-set-certificate-c"), "operator-device-C"}} {
		signer := sha256.Sum256(certificate.der)
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineages[i]}},
			{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,1)`, []any{lineages[i]}},
			{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 day')`, []any{signer[:], certificate.der}},
			{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{signer[:], lineages[i]}},
			{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2) ON CONFLICT DO NOTHING`, []any{certificate.channel, signer[:]}},
		} {
			_, err := f.harness.AdminPool().Exec(ctx, statement.sql, statement.args...)
			must(err)
		}
	}
	targets := []uuid.UUID{f.enrolmentB, enrolmentC, f.enrolmentA, f.enrolmentB}
	locks := func(lock func(pgx.Tx) (*mdmboundary.TargetMutationScope, error)) (held []string) {
		t.Helper()
		tx, err := f.harness.ApplicationPool().Begin(ctx)
		must(err)
		defer func() { _ = tx.Rollback(ctx) }()
		scope, err := lock(tx)
		must(err)
		must(scope.Require(tx, targets))
		must(tx.QueryRow(ctx, `SELECT array_agg(classid||':'||objid||':'||objsubid||':'||mode ORDER BY classid,objid) FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND granted`).Scan(&held))
		return held
	}
	each := locks(func(tx pgx.Tx) (*mdmboundary.TargetMutationScope, error) {
		return mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: targets})
	})
	set := locks(func(tx pgx.Tx) (*mdmboundary.TargetMutationScope, error) {
		return mdmboundary.LockTargetMutationSet(ctx, tx, targets)
	})
	// Three channels, three lineages and three manifests.
	if len(each) != 9 || !slices.Equal(each, set) {
		t.Fatalf("the set holds advisory locks %v, the scope %v, want the same nine", set, each)
	}

	// In every phase, wait at the second of three locks: the first is then held
	// and the third is not, whichever function takes them.
	const advisory, tryAdvisory = `SELECT pg_advisory_xact_lock(hashtextextended($1::text,0))`, `SELECT pg_try_advisory_xact_lock(hashtextextended($1::text,0))`
	const device, tryDevice = `SELECT 1 FROM mdm_devices WHERE device_channel_id=$1::text FOR UPDATE`, `SELECT EXISTS(SELECT 1 FROM (SELECT 1 FROM mdm_devices WHERE device_channel_id=$1::text FOR UPDATE SKIP LOCKED) free)`
	keys := func(prefix string, values ...string) (ordered [3]string) {
		for i, value := range values {
			ordered[i] = prefix + value
		}
		return ordered
	}
	manifests := []uuid.UUID{f.enrolmentA, f.enrolmentB, enrolmentC}
	slices.SortFunc(manifests, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	for name, lock := range map[string]func(pgx.Tx) (*mdmboundary.TargetMutationScope, error){
		"scope": func(tx pgx.Tx) (*mdmboundary.TargetMutationScope, error) {
			return mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: targets})
		},
		"set": func(tx pgx.Tx) (*mdmboundary.TargetMutationScope, error) {
			return mdmboundary.LockTargetMutationSet(ctx, tx, targets)
		},
	} {
		for _, phase := range []struct {
			name, hold, waiting, free string
			ordered                   [3]string
		}{
			{"channel", advisory, "%pg_advisory_xact_lock%", tryAdvisory, keys("brewmdm.mdm-device-channel/v1:", "operator-device-C", "operator-device-a", "operator-device-b")},
			{"lineage", advisory, "%pg_advisory_xact_lock%", tryAdvisory, keys("brewmdm.mdm-profile-lineage/v1:", hex.EncodeToString(lineages[0]), hex.EncodeToString(lineages[1]), hex.EncodeToString(lineages[2]))},
			{"device row", device, "%FROM mdm_devices%FOR UPDATE%", tryDevice, keys("", "operator-device-C", "operator-device-a", "operator-device-b")},
			{"manifest", advisory, "%pg_advisory_xact_lock%", tryAdvisory, keys("brewmdm.ddm.enrolment-manifest:", manifests[0].String(), manifests[1].String(), manifests[2].String())},
		} {
			held, err := f.harness.ApplicationPool().Begin(ctx)
			must(err)
			_, err = held.Exec(ctx, phase.hold, phase.ordered[1])
			must(err)
			done := make(chan error, 1)
			go func() {
				done <- pgx.BeginFunc(ctx, f.harness.ApplicationPool(), func(tx pgx.Tx) error {
					_, err := lock(tx)
					return err
				})
			}()
			waitMutationLock(ctx, t, f.harness, done, phase.waiting)
			for i, want := range map[int]bool{0: false, 2: true} {
				var free bool
				must(pgx.BeginFunc(ctx, f.harness.ApplicationPool(), func(tx pgx.Tx) error {
					return tx.QueryRow(ctx, phase.free, phase.ordered[i]).Scan(&free)
				}))
				if free != want {
					t.Errorf("the %s waits for the second %s: number %d free = %t, want %t", name, phase.name, i+1, free, want)
				}
			}
			must(held.Rollback(ctx))
			must(<-done)
		}
	}

	if err := pgx.BeginFunc(ctx, f.harness.ApplicationPool(), func(tx pgx.Tx) error {
		_, err := mdmboundary.LockTargetMutationSet(ctx, tx, []uuid.UUID{f.enrolmentA, uuid.New()})
		return err
	}); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("a set with an unknown enrolment: %v, want no rows", err)
	}
}
