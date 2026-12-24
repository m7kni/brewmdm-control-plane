package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The Activation Lock custody step (fragment 1039) is located by content, not
// by its ledger id, so a compose-time renumbering keeps this proof. It starts
// at its exact predecessor, matches a fresh install, backfills only the
// Authenticate times an ADE device's current generation already has, keeps
// every escrow row from the application role's DELETE, and admits only the
// closed, code-free audit shapes.
func TestActivationLockBypassMigrationExtendsExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i := range current.Steps {
		if i == 0 {
			continue
		}
		before, after := fpSnapshotSource(t, current, i), current
		if i+1 < len(current.Steps) {
			after = fpSnapshotSource(t, current, i+1)
		}
		if !bytes.Contains(before.SQL, []byte("mdm_activation_lock_custody")) && bytes.Contains(after.SQL, []byte("CREATE TABLE mdm_activation_lock_custody")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable step introduces Activation Lock custody")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if current.Steps[index-1].ToDigest != prior.HexDigest() || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("Activation Lock custody step does not chain from its exact predecessor")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	// Devices that authenticated before the step: one ADE device whose bridge
	// record matches its current generation (backfilled), one whose bridge
	// record is for an earlier generation and one with no bridge record (both
	// left to the enrolment fallback). The bridge's own parents are not
	// needed for this proof, so its foreign keys are bypassed for the seed.
	adeCurrent, adeEarlier, plain := "albypass-ade-current-"+uuid.NewString(), "albypass-ade-earlier-"+uuid.NewString(), "albypass-plain-"+uuid.NewString()
	currentGeneration := uuid.New()
	authenticatedAt := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	seed, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`SET LOCAL session_replication_role = replica`, nil},
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios','iPhone','iOS','26.1',$2),($3,'ios','iPhone','iOS','26.1',gen_random_uuid()),($4,'ios','iPhone','iOS','26.1',gen_random_uuid())`, []any{adeCurrent, currentGeneration, adeEarlier, plain}},
		{`INSERT INTO mdm_ade_bridge_authentications(challenge_sha256,certificate_sha256,device_channel_id,authentication_generation,authenticated_at) VALUES(sha256('a'::bytea),sha256('b'::bytea),$1,$2,$3),(sha256('c'::bytea),sha256('d'::bytea),$4,gen_random_uuid(),$3)`, []any{adeCurrent, currentGeneration, authenticatedAt, adeEarlier}},
	} {
		if _, err = seed.Exec(ctx, statement.sql, statement.args...); err != nil {
			_ = seed.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated Activation Lock catalog differs from a fresh install")
	}
	app, admin := h.ApplicationPool(), h.MigrationPool()
	var rows int
	if err = app.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_activation_lock_custody)+(SELECT count(*) FROM mdm_activation_lock_bypass_escrow)`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("step backfilled rows=%d err=%v", rows, err)
	}
	var backfilledDevice string
	var backfilledGeneration uuid.UUID
	var backfilledAt time.Time
	if err = app.QueryRow(ctx, `SELECT device_channel_id,authentication_generation,authenticated_at FROM mdm_activation_lock_authentications`).Scan(&backfilledDevice, &backfilledGeneration, &backfilledAt); err != nil ||
		backfilledDevice != adeCurrent || backfilledGeneration != currentGeneration || !backfilledAt.Equal(authenticatedAt) {
		t.Fatalf("ADE backfill device=%q generation=%s at=%s err=%v", backfilledDevice, backfilledGeneration, backfilledAt, err)
	}
	var catalogued int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM notification_event_catalogue WHERE event_type='mdm.activation-lock.bypass-code-missed'`).Scan(&catalogued); err != nil || catalogued != 1 {
		t.Fatalf("missed alarm not catalogued: %d %v", catalogued, err)
	}
	for _, statement := range []string{`DELETE FROM mdm_activation_lock_bypass_escrow`, `DELETE FROM mdm_activation_lock_custody`, `TRUNCATE mdm_activation_lock_bypass_escrow`, `UPDATE mdm_activation_lock_reveal_challenges SET reason_code='other'`, `DELETE FROM mdm_activation_lock_reveal_challenges`, `DELETE FROM mdm_activation_lock_authentications`,
		`INSERT INTO mdm_activation_lock_authentications(device_channel_id,authentication_generation,authenticated_at) VALUES('` + plain + `',gen_random_uuid(),clock_timestamp())`,
		`UPDATE mdm_activation_lock_authentications SET authenticated_at=clock_timestamp()`} {
		if _, err = app.Exec(ctx, statement); err == nil {
			t.Fatalf("application role may run %q", statement)
		}
	}
	actor, subject, escrow, command := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err = admin.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insert := func(eventType string, user any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, uuid.New(), eventType, user, subject, data)
		return err
	}
	for _, tc := range []struct {
		event string
		user  any
		data  string
		ok    bool
	}{
		{"mdm.activation-lock.bypass-code-escrowed", nil, `{"schemaVersion":1,"commandUuid":"` + command.String() + `"}`, true},
		{"mdm.activation-lock.bypass-code-escrowed", nil, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","bypassCode":"X"}`, false},
		{"mdm.activation-lock.bypass-code-escrowed", actor, `{"schemaVersion":1,"commandUuid":"` + command.String() + `"}`, false},
		{"mdm.activation-lock.bypass-code-missed", nil, `{"schemaVersion":1,"platform":"ios","windowEndsAt":"2031-01-01T00:00:00Z"}`, true},
		{"mdm.activation-lock.bypass-code-missed", nil, `{"schemaVersion":1,"platform":"tvos","windowEndsAt":"2031-01-01T00:00:00Z"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":"` + command.String() + `","escrowCurrent":true,"reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, true},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":"` + command.String() + `","escrowCurrent":false,"reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, true},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, true},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":"` + command.String() + `","escrowCurrent":"yes","reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":"previous","escrowCurrent":false,"reasonCode":"device_recovery","stepUp":"per-reveal-assertion"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"device_recovery","stepUp":"fresh-native-owner"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"free text","stepUp":"per-reveal-assertion"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", actor, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"other","stepUp":"session"}`, false},
		{"mdm.activation-lock.bypass-code-revealed", nil, `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"other","stepUp":"per-reveal-assertion"}`, false},
		{"mdm.activation-lock.policy-requested", actor, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","allowedWhileSupervised":true}`, true},
		{"mdm.activation-lock.policy-requested", actor, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","allowedWhileSupervised":"yes"}`, false},
	} {
		if err := insert(tc.event, tc.user, tc.data); (err == nil) != tc.ok {
			t.Fatalf("%s %s admitted=%v err=%v", tc.event, tc.data, err == nil, err)
		}
	}
	// The baseline summary names no device and carries only a positive count.
	baseline := func(subject any, user any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,'mdm.activation-lock.bypass-code-baseline',$2,$3,clock_timestamp(),$4::jsonb)`, uuid.New(), user, subject, data)
		return err
	}
	if err = baseline(nil, nil, `{"schemaVersion":1,"count":100}`); err != nil {
		t.Fatalf("baseline summary refused: %v", err)
	}
	for _, refused := range []struct {
		subject, user any
		data          string
	}{
		{subject, nil, `{"schemaVersion":1,"count":100}`},
		{nil, actor, `{"schemaVersion":1,"count":100}`},
		{nil, nil, `{"schemaVersion":1,"count":0}`},
		{nil, nil, `{"schemaVersion":1,"count":1,"devices":["x"]}`},
	} {
		if err = baseline(refused.subject, refused.user, refused.data); err == nil {
			t.Fatalf("baseline admitted %+v", refused)
		}
	}
	// The generation recorder is the table's only writer: an application-role
	// rotation still records through it.
	device := "albypass-migration-" + uuid.NewString()
	if _, err = admin.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','26.1')`, device); err != nil {
		t.Fatal(err)
	}
	if _, err = app.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, device); err != nil {
		t.Fatalf("application role cannot rotate a generation: %v", err)
	}
	var recorded int
	if err = app.QueryRow(ctx, `SELECT count(*) FROM mdm_activation_lock_authentications a JOIN mdm_devices d USING(device_channel_id) WHERE d.device_channel_id=$1 AND a.authentication_generation=d.authentication_generation`, device).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("generation not recorded: %d %v", recorded, err)
	}
	var definer bool
	var config []string
	if err = admin.QueryRow(ctx, `SELECT prosecdef,proconfig FROM pg_proc WHERE proname='record_mdm_activation_lock_authentication'`).Scan(&definer, &config); err != nil || !definer || len(config) != 1 || config[0] != "search_path=pg_catalog" {
		t.Fatalf("recorder definer=%v config=%v err=%v", definer, config, err)
	}
	// Every predecessor event keeps its exact admission: a value-bearing Lost
	// Mode request is still refused and a valid one still admitted.
	if err = insert("mdm.lost-mode.requested", actor, `{"schemaVersion":1,"commandUuid":"`+command.String()+`","command":"EnableLostMode"}`); err != nil {
		t.Fatalf("predecessor event refused: %v", err)
	}
	if err = insert("mdm.lost-mode.requested", actor, `{"schemaVersion":1,"commandUuid":"`+command.String()+`","command":"EnableLostMode","message":"x"}`); err == nil {
		t.Fatal("predecessor constraint was widened")
	}
}
