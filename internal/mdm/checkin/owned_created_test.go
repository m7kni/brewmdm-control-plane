package checkin

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOwnedUserAndEnrolmentNativeCreationOutcomes(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	token := raceToken(t, f.channel, "user-creation")
	token.UserID = "owned-user"
	token.UserShortName = "before"
	requireSignedStatus(f.ctx, t, graph.transport, token, 200)
	var id uuid.UUID
	var userCreated, enrolmentCreated time.Time
	var tally int
	if err := f.pool.QueryRow(f.ctx, `SELECT e.id,e.created_at,u.created_at,e.token_update_tally FROM mdm_enrolments e JOIN mdm_users u USING(user_channel_id,device_channel_id) WHERE e.normalised_id=$1`, f.channel+":owned-user").Scan(&id, &enrolmentCreated, &userCreated, &tally); err != nil || tally != 1 {
		t.Fatal("new user/enrolment producer outcomes did not commit", err)
	}
	token.UserShortName = "after"
	requireSignedStatus(f.ctx, t, graph.transport, token, 200)
	var same bool
	if err := f.pool.QueryRow(f.ctx, `SELECT e.id=$2 AND e.created_at=$3 AND u.created_at=$4 AND u.short_name='after' AND e.token_update_tally=2 FROM mdm_enrolments e JOIN mdm_users u USING(user_channel_id,device_channel_id) WHERE e.normalised_id=$1`, f.channel+":owned-user", id, enrolmentCreated, userCreated).Scan(&same); err != nil || !same {
		t.Fatal("existing user/enrolment timestamps or UUID were replaced", err)
	}
}

func TestOwnedNewEnrolmentRejectsNonfiniteProducerCreation(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION owned_nonfinite_created() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.created_at='infinity'::timestamptz; RETURN NEW; END $$; CREATE TRIGGER owned_nonfinite_created BEFORE INSERT ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION owned_nonfinite_created()`); err != nil {
		t.Fatal(err)
	}
	token := raceToken(t, f.channel, "nonfinite-creation")
	requireSignedStatus(f.ctx, t, graph.transport, token, 400)
	var absent bool
	if err := f.pool.QueryRow(f.ctx, `SELECT NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE normalised_id=$1)`, f.channel).Scan(&absent); err != nil || !absent {
		t.Fatal("nonfinite native creation outcome was adopted", err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER owned_nonfinite_created ON mdm_enrolments`); err != nil {
		t.Fatal(err)
	}
	requireSignedStatus(f.ctx, t, graph.transport, token, 200)
}

func TestOwnedTokenRejectsUntrustedExistingCreationAndTally(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"created_at", "token_update_tally"} {
		t.Run(field, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
			token := raceToken(t, f.channel, "producer-retention")
			requireSignedStatus(f.ctx, t, graph.transport, token, 200)
			var before []byte
			if err := f.pool.QueryRow(f.ctx, `SELECT to_jsonb(e) FROM mdm_enrolments e WHERE normalised_id=$1`, f.channel).Scan(&before); err != nil {
				t.Fatal(err)
			}
			rewrite := "NEW.created_at=clock_timestamp()"
			if field == "token_update_tally" {
				rewrite = "NEW.token_update_tally=NEW.token_update_tally+1"
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION owned_rewrite_enrolment() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+rewrite+`; RETURN NEW; END $$; CREATE TRIGGER owned_rewrite_enrolment BEFORE UPDATE ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION owned_rewrite_enrolment()`); err != nil {
				t.Fatal(err)
			}
			// Values are valid native SQL types/defaults, but are NOT permission to
			// replace an existing creation timestamp or the predeclared next tally.
			requireSignedStatus(f.ctx, t, graph.transport, token, 400)
			var after []byte
			if err := f.pool.QueryRow(f.ctx, `SELECT to_jsonb(e) FROM mdm_enrolments e WHERE normalised_id=$1`, f.channel).Scan(&after); err != nil || !bytes.Equal(before, after) {
				t.Fatal("untrusted producer fields were adopted or partly committed", err)
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER owned_rewrite_enrolment ON mdm_enrolments`); err != nil {
				t.Fatal(err)
			}
			requireSignedStatus(f.ctx, t, graph.transport, token, 200)
		})
	}
}
