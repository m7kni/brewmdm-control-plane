package fingerprinttest_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMigration245SettingsWriterAttribution(t *testing.T) {
	ctx := t.Context()
	target, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	step := -1
	for i, migration := range target.Steps {
		if migration.ID == "245" {
			step = i
			break
		}
	}
	if step < 0 {
		t.Fatal("migration 245 missing")
	}
	prior := fingerprinttest.SnapshotSource(t, target, step)
	const digest244 = "23b35a2f407bce061b3a1fe0d28d5c9b0a8541e3a42e379eea590a49cef9d31b"
	if prior.HexDigest() != digest244 {
		t.Fatalf("migration 245 predecessor = %s, want %s", prior.HexDigest(), digest244)
	}
	if step+1 < len(target.Steps) {
		target = fingerprinttest.SnapshotSource(t, target, step+1)
	}

	h := testdb.Start(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(code, constraint, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, query, args...)
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != code || (constraint != "" && pgerr.ConstraintName != constraint) {
			t.Fatalf("want %s (%s), got %v", code, constraint, err)
		}
	}
	owner, session, browserEvent := uuid.New(), uuid.New(), uuid.New()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO third_party_patcher_profile_revisions
		(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
		VALUES (1,'1.0','{"fixture":true}',$1,$2,$3)`, owner, session, at)
	exec(`INSERT INTO runtime_settings (key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
		VALUES ('fixture.setting','"retained"',1,$1,$2,$3)`, owner, session, at)
	const runtimeEvent = "settings.runtime.changed"
	const controlEvent = "command-analytics.user-origin.control-updated"
	const insert = `INSERT INTO audit_events (id,event_type,actor_user_id,subject_id,data,occurred_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6)`
	legacyData := fmt.Sprintf(`{"schemaVersion":1,"sessionId":%q,"key":"fixture.setting","revision":1,"before":"default","after":"retained"}`, session.String())
	exec(insert, browserEvent, runtimeEvent, owner, nil, legacyData, at)
	// An unrecognised name can fail any of the three inherited umbrella checks.
	refuse("23514", "", insert, uuid.New(), controlEvent, owner, nil, `{"schemaVersion":1}`, at)
	refuse("23514", "audit_events_runtime_setting_check", insert, uuid.New(), runtimeEvent, owner, nil, `{"schemaVersion":1,"key":"fixture.setting","revision":2}`, at)

	fingerprinttest.Apply(ctx, t, h, target)
	if !bytes.Equal(fingerprinttest.CatalogFingerprint(ctx, t, h), fresh) {
		t.Fatal("catalogue after 245 differs from fresh schema")
	}
	var draftKept, settingKept, auditKept bool
	if err := app.QueryRow(ctx, `SELECT
		(SELECT catalogue_release='1.0' AND settings='{"fixture":true}' AND saved_by_user_id=$1
		 AND saved_by_session_id=$2 AND saved_at=$3 AND agent_use_id IS NULL FROM third_party_patcher_profile_revisions WHERE revision=1),
		(SELECT value='"retained"' AND revision=1 AND updated_by_user_id=$1
		 AND updated_by_session_id=$2 AND updated_at=$3 AND agent_use_id IS NULL FROM runtime_settings WHERE key='fixture.setting'),
		(SELECT actor_user_id=$1 AND data=$5::jsonb AND occurred_at=$3 FROM audit_events WHERE id=$4)`,
		owner, session, at, browserEvent, legacyData).Scan(&draftKept, &settingKept, &auditKept); err != nil || !draftKept || !settingKept || !auditKept {
		t.Fatalf("retained browser evidence: draft=%t setting=%t audit=%t err=%v", draftKept, settingKept, auditKept, err)
	}

	token, draftUse, settingsUse := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at)
		VALUES ($1,'fixture',$2,$3,$4,$4::timestamptz + interval '1 hour')`, token, make([]byte, 32), owner, at)
	exec(`INSERT INTO api_token_audit_events
		(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,occurred_at,request_operation)
		VALUES ($1,'use','api-token',$3,$4,$4,ARRAY['agent:operations'],$5,'POST /api/v1/settings/third-party-patcher/revisions'),
		       ($2,'use','api-token',$3,$4,$4,ARRAY['agent:operations'],$5,'PUT /api/v1/settings/runtime/{key}')`, draftUse, settingsUse, owner, token, at)
	for _, tc := range []struct {
		sql, xor string
		use      uuid.UUID
	}{
		{`INSERT INTO third_party_patcher_profile_revisions
			(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,agent_use_id,saved_at)
			VALUES ($1::bigint,'1.0','{}',$2,$3,$4,$5)`, "third_party_patcher_revision_actor_evidence_check", draftUse},
		{`INSERT INTO runtime_settings (key,value,revision,updated_by_user_id,updated_by_session_id,agent_use_id,updated_at)
			VALUES ('fixture.setting' || $1::bigint::text,'true',1,$2,$3,$4,$5)`, "runtime_setting_actor_evidence_check", settingsUse},
	} {
		refuse("23514", tc.xor, tc.sql, 2, owner, nil, nil, at)
		refuse("23514", tc.xor, tc.sql, 2, owner, session, tc.use, at)
		refuse("23514", "", tc.sql, 2, owner, uuid.Nil, nil, at)
		refuse("23503", "", tc.sql, 2, owner, nil, uuid.New(), at)
		exec(tc.sql, 2, owner, nil, tc.use, at)
		refuse("23505", "", tc.sql, 3, owner, nil, tc.use, at)
		exec(tc.sql, 3, owner, session, nil, at)
	}
	refuse("42501", "", `UPDATE third_party_patcher_profile_revisions SET saved_by_session_id=$1 WHERE revision=2`, session)
	refuse("42501", "", `DELETE FROM third_party_patcher_profile_revisions WHERE revision=2`)
	refuse("42501", "", `DELETE FROM runtime_settings WHERE key='fixture.setting2'`)

	const runtimeShape = "audit_events_runtime_setting_check"
	const controlShape = "audit_events_user_origin_control_updated_check"
	const agentData = `{"schemaVersion":1,"key":"fixture.setting","revision":2}`
	const mailData = `{"schemaVersion":1,"key":"mail.connection","revision":1,"before":"unconfigured","after":"configured"}`
	const controlData = `{"schemaVersion":1}`
	agentEvent := uuid.New()
	expiringAt := at.Add(-time.Second) // Older than the retained browser fact.
	exec(insert, agentEvent, runtimeEvent, owner, nil, agentData, expiringAt)
	exec(`INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, agentEvent, settingsUse)
	exec(insert, uuid.New(), runtimeEvent, owner, nil, mailData, at)
	exec(insert, uuid.New(), controlEvent, owner, nil, controlData, at)
	exec(insert, uuid.New(), controlEvent, owner, nil, fmt.Sprintf(`{"schemaVersion":1,"sessionId":%q}`, session.String()), at)
	refuse("23514", "", insert, uuid.New(), controlEvent+"-other", owner, nil, controlData, at)
	for _, tc := range []struct {
		event, constraint, valid string
		bad                      []string
	}{
		{runtimeEvent, runtimeShape, agentData, []string{`{}`, `[]`, `{"schemaVersion":1,"key":"fixture.setting"}`, `{"schemaVersion":1,"key":"fixture.setting","revision":"2"}`,
			`{"schemaVersion":1,"key":"fixture.setting","revision":2,"before":"raw"}`, `{"schemaVersion":1,"key":"fixture.setting","revision":2,"after":"raw"}`,
			`{"schemaVersion":1,"key":"fixture.setting","revision":2,"sessionId":null}`, `{"schemaVersion":1,"key":"mail.connection","revision":1,"before":"unconfigured"}`,
			`{"schemaVersion":1,"key":"mail.connection","revision":1,"before":"unconfigured","after":"raw"}`,
			`{"schemaVersion":1,"key":"mail.connection","revision":1,"before":"unconfigured","after":"configured","credential":"raw"}`}},
		{controlEvent, controlShape, controlData, []string{`null`, `[]`, `{}`, `{"schemaVersion":"1"}`, `{"schemaVersion":1,"enabled":false}`, `{"schemaVersion":1,"sessionId":null}`, `{"schemaVersion":1,"sessionId":"00000000-0000-0000-0000-000000000000"}`}},
	} {
		for _, bad := range tc.bad {
			refuse("23514", tc.constraint, insert, uuid.New(), tc.event, owner, nil, bad, at)
		}
		refuse("23514", tc.constraint, insert, uuid.New(), tc.event, nil, nil, tc.valid, at)
		refuse("23514", tc.constraint, insert, uuid.New(), tc.event, owner, uuid.New(), tc.valid, at)
	}

	const appendImages = `INSERT INTO runtime_setting_agent_change_values(event_id,before_value,after_value) VALUES ($1,$2::jsonb,$3::jsonb)`
	refuse("23503", "", appendImages, uuid.New(), `"retained"`, `"private"`)
	refuse("23514", "", appendImages, agentEvent, `"retained"`, `{"field":"no standalone objects"}`)
	exec(appendImages, agentEvent, `"retained"`, `"private"`)
	refuse("42501", "", `UPDATE runtime_setting_agent_change_values SET after_value='false' WHERE event_id=$1`, agentEvent)
	refuse("42501", "", `DELETE FROM runtime_setting_agent_change_values WHERE event_id=$1`, agentEvent)
	var separated bool
	if err := app.QueryRow(ctx, `SELECT e.data=$2::jsonb AND v.before_value='"retained"' AND v.after_value='"private"'
		FROM audit_events e JOIN runtime_setting_agent_change_values v ON v.event_id=e.id WHERE e.id=$1`, agentEvent, agentData).Scan(&separated); err != nil || !separated {
		t.Fatalf("private images are not separate from the audit fact: %v", err)
	}
	deleted, err := retentiondb.New(app).DeleteExpiredDeliveredAuditEvents(ctx, retentiondb.DeleteExpiredDeliveredAuditEventsParams{
		CutoffAt: pgtype.Timestamptz{Time: at, Valid: true}, BatchSize: 100,
	})
	if err != nil || deleted != 1 {
		t.Fatalf("audit retention deleted %d events, want one: %v", deleted, err)
	}
	var expired, browserRetained bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM runtime_setting_agent_change_values WHERE event_id=$1)
		AND NOT EXISTS (SELECT 1 FROM api_agent_domain_events WHERE event_id=$1),
		EXISTS (SELECT 1 FROM audit_events WHERE id=$2)`, agentEvent, browserEvent).Scan(&expired, &browserRetained); err != nil || !expired || !browserRetained {
		t.Fatalf("retention left private images or removed the newer browser fact: %v", err)
	}
}
