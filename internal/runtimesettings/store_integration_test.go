package runtimesettings_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func settingsHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s: %v", role, err)
	}
	token, csrf := sha256.Sum256([]byte("settings-token-"+sessionID.String())), sha256.Sum256([]byte("settings-csrf-"+sessionID.String()))
	// The session was proved two hours ago: a routine settings change relies
	// on the signed-in session, not on a fresh proof.
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp() - interval '2 hours',clock_timestamp() - interval '2 hours',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// seedCustomRoleSession is a signed-in browser of a user whose custom role holds
// exactly capabilities.
func seedCustomRoleSession(ctx context.Context, t *testing.T, harness *testdb.Harness, capabilities ...authz.Capability) auth.Session {
	t.Helper()
	creator, role, user, session := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed custom role session: %v", err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creator)
	exec(`INSERT INTO custom_roles(id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1, $2, 1, $3, clock_timestamp(), $3, clock_timestamp())`, role, "Settings role "+role.String()[:8], creator)
	for _, capability := range capabilities {
		exec(`INSERT INTO custom_role_capabilities(role_id, capability) VALUES ($1, $2)`, role, string(capability))
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, user, role)
	token, csrf := sha256.Sum256([]byte("settings-token-"+session.String())), sha256.Sum256([]byte("settings-csrf-"+session.String()))
	exec(`INSERT INTO sessions(id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, session, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, tx, session.String())
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func auditRows(ctx context.Context, t *testing.T, harness *testdb.Harness) []map[string]any {
	t.Helper()
	rows, err := harness.MigrationPool().Query(ctx, `SELECT actor_user_id::text, data FROM audit_events WHERE event_type = 'settings.runtime.changed' ORDER BY occurred_at, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var actor string
		var data []byte
		if err := rows.Scan(&actor, &data); err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded["actor"] = actor
		out = append(out, decoded)
	}
	return out
}

func settingView(t *testing.T, view runtimesettings.OwnerView, key string) runtimesettings.SettingView {
	t.Helper()
	for _, setting := range view.Settings {
		if setting.Key == key {
			return setting
		}
	}
	t.Fatalf("setting %s missing from the Owner view", key)
	return runtimesettings.SettingView{}
}

func TestOwnerChangesARuntimeSettingAndTheHandlerReadsTheNewValue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.AdvisoryProvidersEnabled.Key()

	view, err := store.OwnerView(ctx, owner)
	if err != nil || !view.WriteAvailable || len(view.Settings) != len(runtimesettings.Shipped.Definitions()) {
		t.Fatalf("Owner view = %d settings, writeAvailable %t, %v", len(view.Settings), view.WriteAvailable, err)
	}
	initial := settingView(t, view, key)
	if string(initial.Value) != "true" || !initial.IsDefault || initial.Revision != 0 || initial.UpdatedAt != nil || initial.Effect == nil {
		t.Fatalf("shipped default view = %+v", initial)
	}
	if enabled, err := runtimesettings.AdvisoryProvidersEnabled.Get(ctx, store); err != nil || !enabled {
		t.Fatalf("handler read before any change = %t, %v; want the shipped default", enabled, err)
	}

	updated, err := store.Update(ctx, owner, key, json.RawMessage("false"), 0)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if string(updated.Value) != "false" || updated.IsDefault || updated.Revision != 1 || updated.UpdatedBy == nil || *updated.UpdatedBy != owner.UserID {
		t.Fatalf("updated view = %+v", updated)
	}
	if enabled, err := runtimesettings.AdvisoryProvidersEnabled.Get(ctx, store); err != nil || enabled {
		t.Fatalf("handler read after the change = %t, %v; want false", enabled, err)
	}

	// A writer holding a stale revision is refused and leaves no trace.
	if _, err := store.Update(ctx, owner, key, json.RawMessage("true"), 0); !errors.Is(err, runtimesettings.ErrConflict) {
		t.Fatalf("stale revision error = %v, want ErrConflict", err)
	}
	if _, err := store.Update(ctx, owner, key, json.RawMessage("true"), 1); err != nil {
		t.Fatalf("second Update() error = %v", err)
	}

	events := auditRows(ctx, t, harness)
	if len(events) != 2 {
		t.Fatalf("audit facts = %d, want 2: %v", len(events), events)
	}
	first, second := events[0], events[1]
	if first["actor"] != owner.UserID || first["sessionId"] != owner.ID || first["key"] != key || first["before"] != true || first["after"] != false || first["revision"] != float64(1) {
		t.Fatalf("first audit fact = %v", first)
	}
	if second["before"] != false || second["after"] != true || second["revision"] != float64(2) {
		t.Fatalf("second audit fact = %v", second)
	}
}

// Two administrators saving the two halves of an ordered pair at once can
// never both be accepted into a pair that is out of order.
func TestEndpointLogReceiptSettingsKeepDistinctLimits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := settingsHarness(t)
	owner := seedSession(ctx, t, h, "owner")
	admin := seedSession(ctx, t, h, "admin")
	pool := h.ApplicationPool()
	store := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	const device = "endpointLogStream.perDeviceRefusedReceipts"
	const instance = "endpointLogStream.perInstanceRefusedReceipts"
	if _, err := store.Update(ctx, owner, device, json.RawMessage("1"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, owner, instance, json.RawMessage("3"), 0); err != nil {
		t.Fatal(err)
	}
	proposed := map[string]json.RawMessage{device: json.RawMessage("2"), instance: json.RawMessage("2")}
	if key, err := runtimesettings.GitOutOfOrder(ctx, pool, proposed); err != nil || key != device {
		t.Fatalf("equal Git pair: %s, %v", key, err)
	}
	outcomes := make(chan error, 2)
	go func() { _, err := store.Update(ctx, owner, device, proposed[device], 1); outcomes <- err }()
	go func() { _, err := store.Update(ctx, admin, instance, proposed[instance], 1); outcomes <- err }()
	first, second := <-outcomes, <-outcomes
	if first == nil {
		first, second = second, first
	}
	if !errors.Is(first, runtimesettings.ErrOutOfOrder) || second != nil {
		t.Fatalf("concurrent saves: %v, %v; want one ordering refusal", first, second)
	}
}

func TestOrderedSettingsStayInOrderUnderConcurrentSaves(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	harness := settingsHarness(t)
	owner, admin := seedSession(ctx, t, harness, "owner"), seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	evidence, offline := runtimesettings.ComplianceEvidenceMaximumAgeSeconds, runtimesettings.ComplianceOfflineDeadlineSeconds

	view, err := store.OwnerView(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string][2]string{evidence.Key(): {offline.Key(), ""}, offline.Key(): {"", evidence.Key()}} {
		shown := settingView(t, view, setting)
		for position, linked := range []*string{shown.AtMostSetting, shown.AtLeastSetting} {
			if (linked == nil) != (want[position] == "") || linked != nil && *linked != want[position] {
				t.Fatalf("%s order = %v / %v, want %v", setting, shown.AtMostSetting, shown.AtLeastSetting, want)
			}
		}
	}

	// Each is valid against the other's stored value, and both together are
	// not: whichever commits first, the other must be refused.
	var revisions [2]int64
	for round := range 8 {
		for index, reset := range []struct{ key, value string }{{evidence.Key(), "86400"}, {offline.Key(), "604800"}} {
			saved, err := store.Update(ctx, owner, reset.key, json.RawMessage(reset.value), revisions[index])
			if err != nil {
				t.Fatalf("round %d reset %s: %v", round, reset.key, err)
			}
			revisions[index] = saved.Revision
		}
		outcomes := make(chan error, 2)
		go func() {
			saved, err := store.Update(ctx, owner, evidence.Key(), json.RawMessage("432000"), revisions[0])
			if err == nil {
				revisions[0] = saved.Revision
			}
			outcomes <- err
		}()
		go func() {
			saved, err := store.Update(ctx, admin, offline.Key(), json.RawMessage("172800"), revisions[1])
			if err == nil {
				revisions[1] = saved.Revision
			}
			outcomes <- err
		}()
		first, second := <-outcomes, <-outcomes
		if (first == nil) == (second == nil) {
			t.Fatalf("round %d: outcomes %v and %v, want exactly one accepted", round, first, second)
		}
		refused := first
		if refused == nil {
			refused = second
		}
		if !errors.Is(refused, runtimesettings.ErrOutOfOrder) || !errors.Is(refused, runtimesettings.ErrInvalidValue) {
			t.Fatalf("round %d: refusal %v, want ErrOutOfOrder", round, refused)
		}
		var low, high int64
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT (SELECT value::text::bigint FROM runtime_settings WHERE key=$1), (SELECT value::text::bigint FROM runtime_settings WHERE key=$2)`, evidence.Key(), offline.Key()).Scan(&low, &high); err != nil || low > high {
			t.Fatalf("round %d: stored pair %d, %d, %v", round, low, high, err)
		}
	}

	// A refused save leaves no audit fact: every fact's revision was stored.
	if events := auditRows(ctx, t, harness); int64(len(events)) != revisions[0]+revisions[1] {
		t.Fatalf("audit facts = %d, want one per accepted save (%v)", len(events), revisions)
	}

	// A pair a later release leaves out of order is not in force, so the view
	// shows the shipped defaults that are.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE runtime_settings SET value = CASE key WHEN $1 THEN '864000'::jsonb ELSE '172800'::jsonb END WHERE key IN ($1, $2)`, evidence.Key(), offline.Key()); err != nil {
		t.Fatal(err)
	}
	view, err = store.OwnerView(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string]string{evidence.Key(): "86400", offline.Key(): "604800"} {
		if shown := settingView(t, view, setting); string(shown.Value) != want || !shown.IsDefault || shown.FollowsDefault || !shown.SavedValueIgnored {
			t.Fatalf("%s shown as %+v, want %s because the saved value is ignored", setting, shown, want)
		}
	}

	// The half that was reset follows the default; only the other is ignored.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE runtime_settings SET value = '[[]]' WHERE key = $1`, offline.Key()); err != nil {
		t.Fatal(err)
	}
	if view, err = store.OwnerView(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if shown := settingView(t, view, offline.Key()); !shown.FollowsDefault || shown.SavedValueIgnored {
		t.Fatalf("reset half of an out-of-order pair = %+v, want following the default", shown)
	}
	if shown := settingView(t, view, evidence.Key()); shown.FollowsDefault || !shown.SavedValueIgnored || string(shown.Value) != "86400" {
		t.Fatalf("saved half of an out-of-order pair = %+v, want its saved value ignored", shown)
	}
}

// A saved value a later release's bounds no longer accept is not in force. The
// view says it is ignored, which is neither following the default nor a choice
// that happens to equal it, and a reset or a valid save settles it.
func TestAnOutOfBoundsStoredValueIsShownAsIgnored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	setting := runtimesettings.MaintenanceQuotaBatchSize
	shown := func() runtimesettings.SettingView {
		t.Helper()
		view, err := store.OwnerView(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return settingView(t, view, setting.Key())
	}
	if saved, err := store.Update(ctx, owner, setting.Key(), json.RawMessage("500"), 0); err != nil || saved.SavedValueIgnored || shown().SavedValueIgnored {
		t.Fatalf("a valid saved value = %+v, %v; want it in force", saved, err)
	}
	outOfBounds := func() {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE runtime_settings SET value = '999999' WHERE key = $1`, setting.Key()); err != nil {
			t.Fatal(err)
		}
	}
	outOfBounds()
	if got := shown(); !got.SavedValueIgnored || got.FollowsDefault || !got.IsDefault || string(got.Value) != "1000" || got.Revision != 1 {
		t.Fatalf("out-of-bounds saved value = %+v, want the default in force and the saved value ignored", got)
	}
	if reset, err := store.Reset(ctx, owner, setting.Key(), 1); err != nil || reset.SavedValueIgnored || !reset.FollowsDefault || shown().SavedValueIgnored {
		t.Fatalf("reset of an ignored value = %+v, %v", reset, err)
	}
	outOfBounds()
	if saved, err := store.Update(ctx, owner, setting.Key(), json.RawMessage("600"), 2); err != nil || saved.SavedValueIgnored || saved.FollowsDefault || shown().SavedValueIgnored {
		t.Fatalf("valid save over an ignored value = %+v, %v", saved, err)
	}
}

// A reset is a change: it needs governance.mutate from a browser session and
// may not put an ordered pair out of order, exactly as a save.
func TestResetIsHeldToTheSameAuthorityAndOrderAsASave(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	auditor := seedSession(ctx, t, harness, "auditor")
	reader := seedCustomRoleSession(ctx, t, harness, authz.GovernanceRead, authz.AuditRead)
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	evidence, offline := runtimesettings.ComplianceEvidenceMaximumAgeSeconds.Key(), runtimesettings.ComplianceOfflineDeadlineSeconds.Key()
	for _, save := range []struct{ key, value string }{{offline, "2592000"}, {evidence, "1209600"}} {
		if _, err := store.Update(ctx, owner, save.key, json.RawMessage(save.value), 0); err != nil {
			t.Fatal(err)
		}
	}

	agent := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New(), Capability: authz.GovernanceMutate}}
	for name, session := range map[string]auth.Session{"auditor": auditor, "custom reader": reader, "agent": agent} {
		if _, err := store.Reset(ctx, session, evidence, 1); !errors.Is(err, runtimesettings.ErrForbidden) {
			t.Errorf("%s reset = %v, want ErrForbidden", name, err)
		}
	}
	// The default deadline of seven days is below the fourteen days of evidence
	// saved, so following it would put the pair out of order.
	if _, err := store.Reset(ctx, owner, offline, 1); !errors.Is(err, runtimesettings.ErrOutOfOrder) {
		t.Fatalf("out-of-order reset = %v, want ErrOutOfOrder", err)
	}
	view, err := store.OwnerView(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{evidence: "1209600", offline: "2592000"} {
		if shown := settingView(t, view, key); string(shown.Value) != want || shown.Revision != 1 || shown.FollowsDefault {
			t.Fatalf("%s after refused resets = %+v, want %s at revision 1", key, shown, want)
		}
	}
	if events := auditRows(ctx, t, harness); len(events) != 2 {
		t.Fatalf("audit facts = %v, want the two saves only", events)
	}
	// Lowering the other half first allows it.
	if _, err := store.Reset(ctx, owner, evidence, 1); err != nil {
		t.Fatal(err)
	}
	if reset, err := store.Reset(ctx, owner, offline, 1); err != nil || !reset.FollowsDefault {
		t.Fatalf("reset once in order = %+v, %v", reset, err)
	}
}

func TestRuntimeSettingUpdateRefusesBadInputAndReadOnlyActors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	auditor := seedSession(ctx, t, harness, "auditor")
	operator := seedSession(ctx, t, harness, "operator")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	retention := runtimesettings.LostModeLocationRetentionSeconds.Key()

	if _, err := store.Update(ctx, owner, retention, json.RawMessage("60"), 0); !errors.Is(err, runtimesettings.ErrInvalidValue) {
		t.Fatalf("out-of-bounds value error = %v", err)
	}
	if _, err := store.Update(ctx, owner, retention, json.RawMessage("\"3600\""), 0); !errors.Is(err, runtimesettings.ErrInvalidValue) {
		t.Fatalf("wrongly typed value error = %v", err)
	}
	if _, err := store.Update(ctx, owner, "mdm.notASetting", json.RawMessage("true"), 0); !errors.Is(err, runtimesettings.ErrUnknownSetting) {
		t.Fatalf("unknown key error = %v", err)
	}

	view, err := store.OwnerView(ctx, auditor)
	if err != nil || view.WriteAvailable {
		t.Fatalf("auditor view writeAvailable = %t, %v; want a read-only view", view.WriteAvailable, err)
	}
	if _, err := store.Update(ctx, auditor, retention, json.RawMessage("3600"), 0); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("auditor update error = %v, want ErrForbidden", err)
	}
	if _, err := store.OwnerView(ctx, operator); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("operator view error = %v, want ErrForbidden (no governance.read)", err)
	}
	delegated := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New(), Capability: authz.GovernanceMutate}}
	if _, err := store.Update(ctx, delegated, retention, json.RawMessage("3600"), 0); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("delegated update error = %v, want ErrForbidden", err)
	}
	if events := auditRows(ctx, t, harness); len(events) != 0 {
		t.Fatalf("refused updates wrote audit facts: %v", events)
	}
	if value, err := runtimesettings.LostModeLocationRetentionSeconds.Get(ctx, store); err != nil || value != 604800 {
		t.Fatalf("retention after refused updates = %d, %v", value, err)
	}
}

// A handler that holds a transaction reads its setting through it: with a
// one-connection pool a second pool read would wait for ever, and a failed
// read must leave the caller's transaction usable.
func TestInTxReadsThroughTheCallersTransactionWithoutASecondConnection(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	if _, err := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped).Update(ctx, owner, runtimesettings.AdvisoryProvidersEnabled.Key(), json.RawMessage("false"), 0); err != nil {
		t.Fatal(err)
	}
	config := harness.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	store := runtimesettings.NewStore(single, runtimesettings.Shipped)
	tx, err := single.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	readCtx, readCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readCancel()
	enabled, err := runtimesettings.AdvisoryProvidersEnabled.Get(readCtx, store.InTx(tx))
	if err != nil || enabled {
		t.Fatalf("in-transaction read = %t, %v; want the stored false", enabled, err)
	}
	if retention, err := runtimesettings.LostModeLocationRetentionSeconds.Get(readCtx, store.InTx(tx)); err != nil || retention != 604800 {
		t.Fatalf("in-transaction read of an unsaved setting = %d, %v; want the default", retention, err)
	}
	// A read that fails inside its savepoint (here the table is not on the
	// search path) reports unavailable and leaves the transaction usable.
	if _, err := tx.Exec(ctx, `SET LOCAL search_path TO pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if enabled, err := runtimesettings.AdvisoryProvidersEnabled.Get(readCtx, store.InTx(tx)); !errors.Is(err, runtimesettings.ErrUnavailable) || !enabled {
		t.Fatalf("failed in-transaction read = %t, %v; want the default and ErrUnavailable", enabled, err)
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatalf("transaction unusable after the reads: %v", err)
	}
}

// A reader of several settings gets them all in one query through its own
// transaction: stored values, defaults for keys with nothing stored, and no
// answer at all for a key it did not ask for or a read that failed.
func TestReadInTxReadsSeveralSettingsOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	idle, absolute := runtimesettings.SessionIdleTimeoutSeconds, runtimesettings.SessionAbsoluteLifetimeSeconds
	if _, err := store.Update(ctx, owner, idle.Key(), json.RawMessage("900"), 0); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	source, err := store.ReadInTx(ctx, tx, idle.Key(), absolute.Key())
	if err != nil {
		t.Fatal(err)
	}
	if value, err := idle.Get(ctx, source); err != nil || value != 900 {
		t.Fatalf("stored setting = %d, %v; want 900", value, err)
	}
	if value, err := absolute.Get(ctx, source); err != nil || value != absolute.Default() {
		t.Fatalf("unsaved setting = %d, %v; want the default", value, err)
	}
	if _, err := runtimesettings.AdvisoryProvidersEnabled.Get(ctx, source); !errors.Is(err, runtimesettings.ErrUnavailable) {
		t.Fatalf("a setting that was not read = %v, want ErrUnavailable", err)
	}
	if _, err := store.ReadInTx(ctx, tx, "sessions.unknown"); !errors.Is(err, runtimesettings.ErrUnknownSetting) {
		t.Fatalf("unknown key = %v, want ErrUnknownSetting", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL search_path TO pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadInTx(ctx, tx, idle.Key()); !errors.Is(err, runtimesettings.ErrUnavailable) {
		t.Fatalf("failed read = %v, want ErrUnavailable", err)
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatalf("transaction unusable after the failed read: %v", err)
	}
}

func TestRuntimeSettingsTableRefusesValuesAndAuditFactsOutsideTheContract(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	app := harness.ApplicationPool()
	for _, statement := range []string{
		`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('Bad.Key','true',1,$1,$2,clock_timestamp())`,
		`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('test.object','{}',1,$1,$2,clock_timestamp())`,
		`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('test.zero','true',0,$1,$2,clock_timestamp())`,
		`INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'sessionId',$2::text,'key','test.flag','before',true,'after',false))`,
		`INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'sessionId',$2::text,'key','test.flag','before',true,'after','{}'::jsonb,'revision',1))`,
		`INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'sessionId',$2::text,'key','test.flag','before',true,'after',false,'revision',1,'extra',1))`,
	} {
		if _, err := app.Exec(ctx, statement, owner.UserID, owner.ID); err == nil {
			t.Errorf("schema accepted: %s", statement)
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'sessionId',$2::text,'key','test.flag','before',true,'after',false,'revision',1))`, owner.UserID, owner.ID); err != nil {
		t.Fatalf("schema refused a well-formed audit fact: %v", err)
	}
	if _, err := app.Exec(ctx, `DELETE FROM runtime_settings`); err == nil {
		t.Fatal("the application role may delete runtime settings")
	}
}

// #1699 AC3: an Owner saves only the SecurityInfo interval. The save is
// audited, survives a restart (a new store over the same database), leaves the
// installed-app interval at its default, and a value outside the manifest's
// bounds or from a read-only actor is refused.
func TestInventoryScheduleSettingsSaveAuditAndSurviveRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	auditor := seedSession(ctx, t, harness, "auditor")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.SecurityInfoCadenceSeconds.Key()

	if _, err := store.Update(ctx, owner, key, json.RawMessage("60"), 0); err == nil {
		t.Fatal("an interval below the manifest minimum was saved")
	}
	if _, err := store.Update(ctx, owner, key, json.RawMessage("99999999"), 0); err == nil {
		t.Fatal("an interval above the manifest maximum was saved")
	}
	if _, err := store.Update(ctx, auditor, key, json.RawMessage("3600"), 0); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("auditor save error = %v, want ErrForbidden", err)
	}
	if events := auditRows(ctx, t, harness); len(events) != 0 {
		t.Fatalf("refused saves wrote audit facts: %v", events)
	}
	if _, err := store.Update(ctx, owner, key, json.RawMessage("3600"), 0); err != nil {
		t.Fatalf("Owner save: %v", err)
	}
	restarted := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	if got, err := runtimesettings.SecurityInfoCadenceSeconds.Get(ctx, restarted); err != nil || got != 3600 {
		t.Fatalf("security interval after restart = %d, %v", got, err)
	}
	if got, err := runtimesettings.InstalledApplicationsCadenceSeconds.Get(ctx, restarted); err != nil || got != 86400 {
		t.Fatalf("installed apps interval after restart = %d, %v; want the default", got, err)
	}
	events := auditRows(ctx, t, harness)
	if len(events) != 1 || events[0]["key"] != key || events[0]["actor"] != owner.UserID || events[0]["after"] != float64(3600) {
		t.Fatalf("audit facts = %v", events)
	}
}

// An Owner's saved organisation and support contact are what every reader
// reads, through the pool and through a transaction; clearing a field omits it
// again; an unauthorised or unusable change is refused and changes nothing.
func TestOrganisationContactIsSavedReadClearedAndRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner, auditor := seedSession(ctx, t, harness, "owner"), seedSession(ctx, t, harness, "auditor")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	want := runtimesettings.Organisation{DisplayName: "Example Ltd", HelpDeskName: "Example IT", SupportEmail: "help@example.test", SupportPhone: "+44 20 7946 0000", SupportLink: "https://help.example.test/mac"}
	read := func(want runtimesettings.Organisation) {
		t.Helper()
		// A new store holds nothing from the save.
		fresh := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
		if got, err := fresh.Organisation(ctx); err != nil || got != want {
			t.Fatalf("organisation = %+v, %v; want %+v", got, err, want)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if got, err := fresh.OrganisationInTx(ctx, tx); err != nil || got != want {
			t.Fatalf("organisation in a transaction = %+v, %v; want %+v", got, err, want)
		}
	}
	read(runtimesettings.Organisation{})
	save := func(key, value string, revision int64) error {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Update(ctx, owner, key, encoded, revision)
		return err
	}
	for key, value := range map[string]string{
		"organisation.displayName":  want.DisplayName,
		"organisation.helpDeskName": want.HelpDeskName,
		"organisation.supportEmail": want.SupportEmail,
		"organisation.supportPhone": want.SupportPhone,
		"organisation.supportLink":  want.SupportLink,
	} {
		if err := save(key, value, 0); err != nil {
			t.Fatalf("save %s: %v", key, err)
		}
	}
	read(want)
	if err := save("organisation.supportLink", "javascript:alert(1)", 1); !errors.Is(err, runtimesettings.ErrInvalidValue) {
		t.Fatalf("an unusable link = %v, want ErrInvalidValue", err)
	}
	if _, err := store.Update(ctx, auditor, "organisation.displayName", json.RawMessage(`"Other Ltd"`), 1); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("an auditor's change = %v, want ErrForbidden", err)
	}
	read(want)
	if err := save("organisation.helpDeskName", "", 1); err != nil {
		t.Fatalf("clear: %v", err)
	}
	want.HelpDeskName = ""
	read(want)
	if events := auditRows(ctx, t, harness); len(events) != 6 || events[5]["before"] != "Example IT" || events[5]["after"] != "" {
		t.Fatalf("audit facts = %v", events)
	}
}

func defaultedRegistry(fallback int64) (*runtimesettings.Registry, runtimesettings.Setting[int64]) {
	registry := runtimesettings.NewRegistry()
	setting := runtimesettings.Integer(registry, runtimesettings.Metadata{Key: "test.cadence", Group: "test", GroupLabel: "Test", Label: "Cadence", Description: "A test cadence."}, runtimesettings.UnitSeconds, 1, 1000, fallback)
	return registry, setting
}

// An untouched or reset setting follows the product default of the release that
// reads it; an explicit choice, even one equal to today's default, is pinned.
// Reset survives a restart (a second store over the same rows), moves the
// revision on, is audited, and a stale pre-reset edit cannot overwrite a later
// decision.
func TestResetReturnsASettingToTheShippedDefaultAndKeepsStaleWritesOut(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	registryV1, cadenceV1 := defaultedRegistry(60)
	storeV1 := runtimesettings.NewStore(harness.ApplicationPool(), registryV1)
	key := cadenceV1.Key()

	view := func(store *runtimesettings.Store) runtimesettings.SettingView {
		t.Helper()
		owned, err := store.OwnerView(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return settingView(t, owned, key)
	}
	if got := view(storeV1); !got.FollowsDefault || got.Revision != 0 {
		t.Fatalf("untouched view = %+v, want following the default at revision 0", got)
	}
	// An explicit value equal to the default is a pin, and the view says so.
	pinned, err := storeV1.Update(ctx, owner, key, json.RawMessage("60"), 0)
	if err != nil || pinned.FollowsDefault || !pinned.IsDefault || pinned.Revision != 1 {
		t.Fatalf("pinned view = %+v, %v; want explicit, equal to the default, revision 1", pinned, err)
	}

	// The same persisted state read by the next release, whose default is 120.
	registryV2, cadenceV2 := defaultedRegistry(120)
	storeV2 := runtimesettings.NewStore(harness.ApplicationPool(), registryV2)
	if got, err := cadenceV2.Get(ctx, storeV2); err != nil || got != 60 {
		t.Fatalf("pinned fleet under the newer default = %d, %v; want its chosen 60", got, err)
	}
	if got := view(storeV2); got.FollowsDefault || got.IsDefault || string(got.Value) != "60" || string(got.Default) != "120" {
		t.Fatalf("pinned editor view under the newer default = %+v", got)
	}

	// Reset follows the default again, whichever release reads it.
	if _, err := storeV1.Reset(ctx, owner, key, 0); !errors.Is(err, runtimesettings.ErrConflict) {
		t.Fatalf("reset with a stale revision = %v, want ErrConflict", err)
	}
	reset, err := storeV1.Reset(ctx, owner, key, 1)
	if err != nil || !reset.FollowsDefault || reset.Revision != 2 || string(reset.Value) != "60" {
		t.Fatalf("reset view = %+v, %v", reset, err)
	}
	// "Restart": a fresh store over the persisted rows.
	if got, err := cadenceV2.Get(ctx, runtimesettings.NewStore(harness.ApplicationPool(), registryV2)); err != nil || got != 120 {
		t.Fatalf("reset fleet under the newer default = %d, %v; want 120", got, err)
	}
	if got := view(storeV2); !got.FollowsDefault || got.Revision != 2 || string(got.Value) != "120" || got.UpdatedBy == nil {
		t.Fatalf("reset editor view under the newer default = %+v", got)
	}
	// Resetting what already follows the default writes nothing.
	again, err := storeV1.Reset(ctx, owner, key, 2)
	if err != nil || !again.FollowsDefault || again.Revision != 2 {
		t.Fatalf("second reset = %+v, %v", again, err)
	}

	// A pre-reset edit (it read revision 1) cannot land, and a re-override works from the current revision.
	if _, err := storeV1.Update(ctx, owner, key, json.RawMessage("90"), 1); !errors.Is(err, runtimesettings.ErrConflict) {
		t.Fatalf("pre-reset edit = %v, want ErrConflict", err)
	}
	if _, err := storeV1.Update(ctx, owner, key, json.RawMessage("90"), 2); err != nil {
		t.Fatalf("re-override: %v", err)
	}
	if _, err := storeV1.Reset(ctx, owner, key, 2); !errors.Is(err, runtimesettings.ErrConflict) {
		t.Fatalf("a reset made from before the re-override = %v, want ErrConflict", err)
	}
	if got := view(storeV2); got.FollowsDefault || string(got.Value) != "90" || got.Revision != 3 {
		t.Fatalf("re-overridden view = %+v", got)
	}

	events := auditRows(ctx, t, harness)
	if len(events) != 3 {
		t.Fatalf("audit facts = %d, want pin, reset and re-override only: %v", len(events), events)
	}
	if events[0]["after"] != float64(60) {
		t.Fatalf("pin fact = %v", events[0])
	}
	if events[1]["revision"] != float64(2) || events[1]["before"] != float64(60) || fmt.Sprint(events[1]["after"]) != "[[]]" {
		t.Fatalf("reset fact = %v", events[1])
	}
	if events[2]["before"] != float64(60) || events[2]["after"] != float64(90) {
		t.Fatalf("re-override fact = %v", events[2])
	}
}

// A past read as of a time the setting followed the default (never saved, or
// reset) reads the default, not the value saved around it.
func TestRuntimeSettingsReadAsOfAcrossAReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	registry, cadence := defaultedRegistry(60)
	store := runtimesettings.NewStore(harness.ApplicationPool(), registry)
	now := func() time.Time {
		var at time.Time
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	times := []time.Time{now()}
	steps := []func() error{
		func() error { _, err := store.Update(ctx, owner, cadence.Key(), json.RawMessage("90"), 0); return err },
		func() error { _, err := store.Reset(ctx, owner, cadence.Key(), 1); return err },
		func() error { _, err := store.Update(ctx, owner, cadence.Key(), json.RawMessage("30"), 2); return err },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			t.Fatal(err)
		}
		times = append(times, now())
	}
	for index, want := range []int64{60, 90, 60, 30} {
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, readErr := cadence.Get(ctx, store.InTxAt(tx, times[index]))
		_ = tx.Rollback(ctx)
		if readErr != nil || got != want {
			t.Errorf("value at time %d = %d, %v; want %d", index, got, readErr, want)
		}
	}
}

func TestSettingHistoryListsChangesForAuditReadersOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	auditor := seedSession(ctx, t, harness, "auditor")
	operator := seedSession(ctx, t, harness, "operator")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.AdvisoryProvidersEnabled.Key()
	if _, err := store.Update(ctx, owner, key, json.RawMessage("false"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Reset(ctx, owner, key, 1); err != nil {
		t.Fatal(err)
	}
	other := runtimesettings.LostModeLocationRetentionSeconds.Key()
	if _, err := store.Update(ctx, owner, other, json.RawMessage("3600"), 0); err != nil {
		t.Fatal(err)
	}
	history, err := store.History(ctx, auditor, key)
	if err != nil || len(history.Entries) != 2 || history.Truncated {
		t.Fatalf("history = %+v, %v; want the two changes of this setting only, all of them", history, err)
	}
	newest, oldest := history.Entries[0], history.Entries[1]
	if newest.Revision != 2 || !newest.AfterFollowsDefault || newest.BeforeFollowsDefault || string(newest.Before) != "false" || string(newest.After) != "true" || newest.ActorUserID != owner.UserID || newest.At.IsZero() {
		t.Fatalf("newest entry = %+v", newest)
	}
	if oldest.Revision != 1 || !oldest.BeforeFollowsDefault || oldest.AfterFollowsDefault || string(oldest.After) != "false" {
		t.Fatalf("oldest entry = %+v", oldest)
	}
	if _, err := store.History(ctx, operator, key); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Fatalf("operator history = %v, want ErrForbidden (no audit.read)", err)
	}
	if _, err := store.History(ctx, auditor, "mdm.notASetting"); !errors.Is(err, runtimesettings.ErrUnknownSetting) {
		t.Fatalf("unknown key history = %v", err)
	}
}

// The settings read and the change history are separate rights: each is refused
// to a session, or an agent grant, that holds only the other.
func TestHistoryNeedsAuditReadAndTheSettingsReadDoesNotGiveIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.AdvisoryProvidersEnabled.Key()
	if _, err := store.Update(ctx, owner, key, json.RawMessage("false"), 0); err != nil {
		t.Fatal(err)
	}

	// Minting a token needs a recent sign-in proof.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "settings agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	agent := func(route string, capability authz.Capability) auth.Session {
		t.Helper()
		admitted, err := tokens.AdmitAgent(ctx, minted.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		return auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: capability}}
	}
	const historyRoute = "GET /api/v1/settings/runtime/{key}/history"
	for name, tc := range map[string]struct {
		session           auth.Session
		history, settings error
	}{
		"session with governance.read only": {seedCustomRoleSession(ctx, t, harness, authz.GovernanceRead), runtimesettings.ErrForbidden, nil},
		"session with audit.read only":      {seedCustomRoleSession(ctx, t, harness, authz.AuditRead), nil, runtimesettings.ErrForbidden},
		"grant of governance.read":          {agent("GET /api/v1/settings/runtime", authz.GovernanceRead), runtimesettings.ErrForbidden, nil},
		"grant of audit.read":               {agent(historyRoute, authz.AuditRead), nil, runtimesettings.ErrForbidden},
	} {
		history, err := store.History(ctx, tc.session, key)
		if !errors.Is(err, tc.history) || err == nil && len(history.Entries) != 1 {
			t.Errorf("%s: history = %+v, %v; want error %v", name, history, err, tc.history)
		}
		if err != nil && history.Entries != nil {
			t.Errorf("%s: a refused history carried %+v", name, history)
		}
		if _, err := store.OwnerView(ctx, tc.session); !errors.Is(err, tc.settings) {
			t.Errorf("%s: settings read error = %v, want %v", name, err, tc.settings)
		}
	}
}

// A history of exactly the limit is whole; one longer answers the latest and
// says older changes are left out, and still knows what came before the oldest
// it shows.
func TestSettingHistorySaysWhenItLeavesOlderChangesOut(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	registry, cadence := defaultedRegistry(60)
	store := runtimesettings.NewStore(harness.ApplicationPool(), registry)
	revision := int64(0)
	save := func() {
		t.Helper()
		if _, err := store.Update(ctx, owner, cadence.Key(), json.RawMessage(fmt.Sprint(100+revision)), revision); err != nil {
			t.Fatal(err)
		}
		revision++
	}
	// Revision 2 is a reset, so revision 3 is a change from the default.
	save()
	if _, err := store.Reset(ctx, owner, cadence.Key(), revision); err != nil {
		t.Fatal(err)
	}
	revision++
	for revision < runtimesettings.HistoryLimit {
		save()
	}
	whole, err := store.History(ctx, owner, cadence.Key())
	if err != nil || whole.Truncated || len(whole.Entries) != runtimesettings.HistoryLimit {
		t.Fatalf("history at the limit = %d entries, truncated %t, %v", len(whole.Entries), whole.Truncated, err)
	}
	if oldest := whole.Entries[len(whole.Entries)-1]; oldest.Revision != 1 || !oldest.BeforeFollowsDefault {
		t.Fatalf("oldest entry of a whole history = %+v", oldest)
	}
	save()
	save()
	cut, err := store.History(ctx, owner, cadence.Key())
	if err != nil || !cut.Truncated || len(cut.Entries) != runtimesettings.HistoryLimit {
		t.Fatalf("history over the limit = %d entries, truncated %t, %v", len(cut.Entries), cut.Truncated, err)
	}
	if newest, oldest := cut.Entries[0], cut.Entries[len(cut.Entries)-1]; newest.Revision != runtimesettings.HistoryLimit+2 || oldest.Revision != 3 || !oldest.BeforeFollowsDefault {
		t.Fatalf("cut history runs from %+v to %+v, want the latest, its oldest made from the default", newest, oldest)
	}
}

// The maintenance cadence and batch settings (#1691) are saved, bounded by the
// protocol limits, refused to a reader and audited, and a new store over the same
// rows (a restart) and the Settings read show what was saved.
func TestMaintenanceSettingsSaveWithinProtocolBoundsAndSurviveRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := settingsHarness(t)
	owner := seedSession(ctx, t, harness, "owner")
	auditor := seedSession(ctx, t, harness, "auditor")
	store := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	cadence, batch := runtimesettings.MaintenanceQuotaCadenceSeconds, runtimesettings.MaintenanceQuotaBatchSize
	if cadence.Default() != 300 || batch.Default() != 1000 || runtimesettings.MaintenanceTransientCadenceSeconds.Default() != 300 {
		t.Fatalf("defaults = %d, %d, %d; want the protocol 300, 1000, 300", cadence.Default(), batch.Default(), runtimesettings.MaintenanceTransientCadenceSeconds.Default())
	}
	transientBatch := runtimesettings.MaintenanceTransientBatchSize
	if transientBatch.Default() != 1000 {
		t.Fatalf("transient batch default = %d, want the protocol 1000", transientBatch.Default())
	}
	for name, attempt := range map[string]struct {
		key, value string
	}{
		"cadence below the minimum": {cadence.Key(), "59"},
		"cadence above the maximum": {cadence.Key(), "86401"},
		"transient batch of zero":   {transientBatch.Key(), "0"},
		"transient batch too large": {transientBatch.Key(), "10001"},
		"batch of zero":             {batch.Key(), "0"},
		"batch above the maximum":   {batch.Key(), "10001"},
		"text for a number":         {batch.Key(), `"500"`},
	} {
		if _, err := store.Update(ctx, owner, attempt.key, json.RawMessage(attempt.value), 0); !errors.Is(err, runtimesettings.ErrInvalidValue) {
			t.Errorf("%s: error = %v, want ErrInvalidValue", name, err)
		}
	}
	for _, key := range []string{batch.Key(), transientBatch.Key()} {
		if _, err := store.Update(ctx, auditor, key, json.RawMessage("500"), 0); !errors.Is(err, runtimesettings.ErrForbidden) {
			t.Fatalf("auditor save of %s = %v, want ErrForbidden", key, err)
		}
	}
	if events := auditRows(ctx, t, harness); len(events) != 0 {
		t.Fatalf("refused saves wrote audit facts: %v", events)
	}

	if _, err := store.Update(ctx, owner, batch.Key(), json.RawMessage("500"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, owner, cadence.Key(), json.RawMessage("3600"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, owner, transientBatch.Key(), json.RawMessage("250"), 0); err != nil {
		t.Fatal(err)
	}
	restarted := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	if got, err := batch.Get(ctx, restarted); err != nil || got != 500 {
		t.Fatalf("batch after restart = %d, %v; want 500", got, err)
	}
	if got, err := transientBatch.Get(ctx, restarted); err != nil || got != 250 {
		t.Fatalf("transient batch after restart = %d, %v; want 250", got, err)
	}
	reopened, err := restarted.OwnerView(ctx, auditor)
	if err != nil {
		t.Fatal(err)
	}
	if got := settingView(t, reopened, cadence.Key()); string(got.Value) != "3600" || got.FollowsDefault || got.Revision != 1 {
		t.Fatalf("Settings view of the cadence = %+v", got)
	}
	if got := settingView(t, reopened, transientBatch.Key()); string(got.Value) != "250" || got.FollowsDefault || got.Revision != 1 {
		t.Fatalf("Settings view of the transient batch = %+v", got)
	}
	events := auditRows(ctx, t, harness)
	if len(events) != 3 || events[2]["key"] != transientBatch.Key() || events[2]["after"] != float64(250) || events[2]["actor"] != owner.UserID || events[0]["key"] != batch.Key() || events[0]["before"] != float64(1000) || events[0]["after"] != float64(500) || events[0]["actor"] != owner.UserID {
		t.Fatalf("audit facts = %v", events)
	}
}

func TestAccessGroupNameTemplate(t *testing.T) {
	h := settingsHarness(t)
	ctx := t.Context()
	owner, reader := seedSession(ctx, t, h, "owner"), seedSession(ctx, t, h, "auditor")
	store := runtimesettings.NewStore(h.ApplicationPool(), runtimesettings.Shipped)
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, reader.UserID, "")
	testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"hostname","op":"equals","value":"Office"}}`)
	key := runtimesettings.ADEDeviceNameTemplate.Key()
	value := json.RawMessage(`"Office-{{SERIAL}}"`)
	// Governance mutation is preset-only. Check the scope restriction itself
	// as well as refusing writes from the limited reader.
	if view, err := store.OwnerView(ctx, reader); err != nil || view.Notices[key] != secrettarget.AccessFieldHint {
		t.Fatalf("scoped template restriction: %q, %v", view.Notices[key], err)
	}
	if _, err := store.Update(ctx, reader, key, value, 0); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Errorf("scoped template: %v", err)
	}
	if _, err := store.Update(ctx, owner, key, value, 0); err != nil {
		t.Fatalf("fleet-wide template: %v", err)
	}
	if _, err := store.Reset(ctx, reader, key, 1); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Errorf("scoped reset: %v", err)
	}
}

func TestAccessGroupGitTemplate(t *testing.T) {
	h := settingsHarness(t)
	ctx := t.Context()
	owner, reader := seedSession(ctx, t, h, "owner"), seedSession(ctx, t, h, "auditor")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, reader.UserID, "")
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		t.Fatal(err)
	}
	save := func(user auth.Session) error {
		return runtimesettings.ApplyGit(ctx, tx, runtimesettings.GitActor{User: uuid.MustParse(user.UserID), Session: uuid.MustParse(user.ID)}, runtimesettings.ADEDeviceNameTemplate.Key(), json.RawMessage(`"{{ASSET_TAG}}"`))
	}
	if err := save(reader); !errors.Is(err, runtimesettings.ErrForbidden) {
		t.Errorf("scoped Git template: %v", err)
	}
	if err := save(owner); err != nil {
		t.Fatal(err)
	}
}

func TestAccessGroupTemplateLeaseOrder(t *testing.T) {
	h := settingsHarness(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, h, "owner")
	store := runtimesettings.NewStore(h.ApplicationPool(), runtimesettings.Shipped)
	key := runtimesettings.ADEDeviceNameTemplate.Key()
	if len(runtimesettings.GitLocks([]string{key})) != 0 {
		t.Error("Git must not reserve the template lock before its group lease")
	}
	err := testdb.BehindGroupWriter(t, h, func(tx pgx.Tx) {
		// The Git writer already holds the lease. The console must still be
		// waiting for it when Git locks and publishes this setting.
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='3s'`); err != nil {
			t.Fatal(err)
		}
		if err := runtimesettings.ApplyGit(ctx, tx, runtimesettings.GitActor{User: uuid.MustParse(owner.UserID), Session: uuid.MustParse(owner.ID)}, key, json.RawMessage(`"{{SERIAL}}"`)); err != nil {
			t.Fatalf("Git template while console waits: %v", err)
		}
	}, func(ctx context.Context) error {
		_, err := store.Update(ctx, owner, key, json.RawMessage(`"{{MODEL}}"`), 0)
		return err
	})
	if !errors.Is(err, runtimesettings.ErrConflict) {
		t.Errorf("stale console save after Git: %v", err)
	}
}
