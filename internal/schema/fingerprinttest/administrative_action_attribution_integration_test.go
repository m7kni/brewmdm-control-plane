package fingerprinttest_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMigration244AdministrativeActionAttribution(t *testing.T) {
	ctx := t.Context()
	target, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	step := -1
	for i, m := range target.Steps {
		if m.ID == "244" {
			step = i
			break
		}
	}
	if step < 0 {
		t.Fatal("migration 244 missing")
	}
	prior := fingerprinttest.SnapshotSource(t, target, step)
	const migration243Digest = "45653466ebb7d0d61b76c5bba1fd66a08f2f9166fd95ce7c355cf2872962fa38"
	if prior.HexDigest() != migration243Digest {
		t.Fatalf("migration 244 predecessor = %s, want %s", prior.HexDigest(), migration243Digest)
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
	owner, session := uuid.New(), uuid.New()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	payload := []byte("fixture profile bytes")
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO third_party_patcher_profile_revisions
		(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
		VALUES (1,'1.0','{}',$1,$2,$3)`, owner, session, at)
	exec(`INSERT INTO third_party_patcher_profile_publications
		(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
		VALUES (1,1,'1.0',$1,$2,$3,$4)`, payload, owner, session, at)
	exec(`INSERT INTO mdm_ade_sync_state (server_id,credential_version) VALUES ('fixture','initial')`)
	exec(`INSERT INTO mdm_ade_profiles
		(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version,retired_by,retired_at)
		VALUES ('fixture','previous','macos',26,0,'{}','initial',$1,$2),
		       ('fixture','first','macos',26,0,'{}','initial',NULL,NULL),
		       ('fixture','second','macos',26,0,'{}','initial',NULL,NULL)`, owner, at)

	const resolution = "mdm.update-latest.resolution-committed"
	const mail = "settings.outbound-mail.test-recorded"
	const insert = `INSERT INTO audit_events (event_type,actor_user_id,actor_device_id,subject_id,data,occurred_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,clock_timestamp())`
	const resolved = `{"schemaVersion":1,"scope":"laptop","resolutionRevision":0,"outcome":"unchanged"}`
	const tested = `{"schemaVersion":1,"revision":1,"outcome":"unknown"}`
	refuse("23514", "", insert, resolution, owner, nil, nil, resolved)
	refuse("23514", "", insert, mail, owner, nil, nil, tested)

	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("catalogue after 244 differs from fresh schema")
	}
	var publicationKept, retirementKept bool
	if err := app.QueryRow(ctx, `SELECT
		(SELECT revision=1 AND catalogue_release='1.0' AND preferences_profile=$1 AND
			published_by_user_id=$2 AND published_by_session_id=$3 AND published_at=$4 AND
			published_by_agent_use_id IS NULL FROM third_party_patcher_profile_publications WHERE publication=1),
		(SELECT retired_by=$2 AND retired_at=$4 AND retired_by_agent_use_id IS NULL
			FROM mdm_ade_profiles WHERE server_id='fixture' AND profile_uuid='previous')`, payload, owner, session, at).
		Scan(&publicationKept, &retirementKept); err != nil || !publicationKept || !retirementKept {
		t.Fatalf("old publication retained=%t; old retirement retained=%t; err=%v", publicationKept, retirementKept, err)
	}

	token, publicationUse, retirementUse := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at)
		VALUES ($1,'fixture',$2,$3,$4,$4::timestamptz + interval '1 hour')`, token, make([]byte, 32), owner, at)
	exec(`INSERT INTO api_token_audit_events
		(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,occurred_at,request_operation)
		VALUES ($1,'use','api-token',$3,$4,$4,ARRAY['agent:operations'],$5,'POST /api/v1/settings/third-party-patcher/publications'),
		       ($2,'use','api-token',$3,$4,$4,ARRAY['agent:operations'],$5,'POST /api/v1/mdm/ade-profiles/{recordId}/retirement')`,
		publicationUse, retirementUse, owner, token, at)
	const publish = `INSERT INTO third_party_patcher_profile_publications
		(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_by_agent_use_id,published_at)
		VALUES ($1,1,'1.0',$2,$3,$4,$5,$6)`
	const xor = "third_party_patcher_publications_attribution_source"
	refuse("23514", xor, publish, 2, payload, owner, nil, nil, at)
	refuse("23514", xor, publish, 2, payload, owner, session, publicationUse, at)
	refuse("23514", "", publish, 2, payload, owner, uuid.Nil, nil, at)
	refuse("23503", "", publish, 2, payload, owner, nil, uuid.New(), at)
	exec(publish, 2, payload, owner, nil, publicationUse, at)
	refuse("23505", "", publish, 3, payload, owner, nil, publicationUse, at)
	refuse("42501", "", `UPDATE third_party_patcher_profile_publications SET published_by_agent_use_id=NULL WHERE publication=2`)
	refuse("42501", "", `DELETE FROM third_party_patcher_profile_publications WHERE publication=2`)

	refuse("23514", "", `UPDATE mdm_ade_profiles SET retired_by_agent_use_id=$1 WHERE profile_uuid='first'`, retirementUse)
	const retire = `UPDATE mdm_ade_profiles SET retired_by=$1,retired_at=$2,retired_by_agent_use_id=$3
		WHERE server_id='fixture' AND profile_uuid=$4`
	refuse("23503", "", retire, owner, at, uuid.New(), "first")
	exec(retire, owner, at, retirementUse, "first")
	refuse("23505", "", retire, owner, at, retirementUse, "second")

	const sessionJSON = `"abcd0000-0000-0000-0000-000000000001"`
	const groupJSON = `"abcd0000-0000-0000-0000-000000000002"`
	const latestShape = "audit_events_update_latest_resolution_committed_check"
	const mailShape = "audit_events_outbound_mail_test_recorded_check"
	with := func(document, key, value string) string {
		return document[:len(document)-1] + fmt.Sprintf(`,%q:%s}`, key, value)
	}
	exec(insert, resolution, owner, nil, nil, resolved)
	exec(insert, resolution, owner, nil, nil, with(`{"schemaVersion":1,"scope":`+groupJSON+`,"resolutionRevision":9223372036854775807,"outcome":"stored"}`, "sessionId", sessionJSON))
	exec(insert, mail, owner, nil, nil, tested)
	exec(insert, mail, owner, nil, nil, with(`{"schemaVersion":1,"revision":9223372036854775807,"outcome":"accepted"}`, "sessionId", sessionJSON))
	exec(insert, mail, owner, nil, nil, `{"schemaVersion":1,"revision":1,"outcome":"not-accepted"}`)
	for _, tc := range []struct{ event, constraint, valid, revisionKey string }{
		{resolution, latestShape, resolved, "resolutionRevision"},
		{mail, mailShape, tested, "revision"},
	} {
		for _, bad := range []string{
			`[]`, `null`, `{}`, with(tc.valid, "extra", `true`), with(tc.valid, "schemaVersion", `"1"`),
			with(tc.valid, "outcome", `"unrecognised"`), with(tc.valid, "sessionId", `null`),
			with(tc.valid, "sessionId", `"ABCD0000-0000-0000-0000-000000000001"`),
			with(tc.valid, "sessionId", `"00000000-0000-0000-0000-000000000000"`),
			with(tc.valid, tc.revisionKey, `"1"`), with(tc.valid, tc.revisionKey, `-1`),
			with(tc.valid, tc.revisionKey, `1.5`), with(tc.valid, tc.revisionKey, `9223372036854775808`),
		} {
			refuse("23514", tc.constraint, insert, tc.event, owner, nil, nil, bad)
		}
		refuse("23514", tc.constraint, insert, tc.event, nil, nil, nil, tc.valid)
		// The older table-wide checks reject these before the event-specific check.
		refuse("23514", "audit_events_actor_user_id_check", insert, tc.event, uuid.Nil, nil, nil, tc.valid)
		refuse("23514", "audit_events_check2", insert, tc.event, owner, uuid.New(), nil, tc.valid)
		refuse("23514", tc.constraint, insert, tc.event, owner, nil, uuid.New(), tc.valid)
	}
	refuse("23514", latestShape, insert, resolution, owner, nil, nil, with(resolved, "scope", `"unknown"`))
	refuse("23514", latestShape, insert, resolution, owner, nil, nil, with(resolved, "scope", `"00000000-0000-0000-0000-000000000000"`))
	refuse("23514", mailShape, insert, mail, owner, nil, nil, with(tested, "revision", `0`))
}
