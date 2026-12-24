package groups

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// groupHistory writes revisions of one group and keeps what each one held.
type groupHistory struct {
	h                     *testdb.Harness
	group, owner          uuid.UUID
	endpoints, enrolments []uuid.UUID
	held                  [][2][]uuid.UUID
}

func newGroupHistory(t *testing.T, devices int) *groupHistory {
	t.Helper()
	h := startGroupSchema(t)
	history := &groupHistory{h: h, group: uuid.New(), owner: uuid.MustParse(seedGroupSession(t.Context(), t, h, "owner").UserID)}
	if err := h.ApplicationPool().QueryRow(t.Context(), `WITH mac AS (
			INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT gen_random_uuid(),'Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew' FROM generate_series(1,$2::integer) AS number RETURNING id
		), channel AS (
			INSERT INTO mdm_devices(device_channel_id,authentication_generation) SELECT 'span-'||number,gen_random_uuid() FROM generate_series(1,$2::integer) AS number RETURNING device_channel_id
		), enrolment AS (
			INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
			SELECT gen_random_uuid(),device_channel_id,device_channel_id,'device',true,'topic','magic','aa',1 FROM channel RETURNING id
		) SELECT ARRAY(SELECT id FROM mac),ARRAY(SELECT id FROM enrolment)`, history.owner, devices).Scan(&history.endpoints, &history.enrolments); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), h.ApplicationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'History',0,$2,now(),now())`, history.group, history.owner); err != nil {
			return err
		}
		return history.write(t, tx, nil, nil)
	}); err != nil {
		t.Fatal(err)
	}
	return history
}

func (history *groupHistory) write(t *testing.T, tx pgx.Tx, endpoints, enrolments []uuid.UUID) error {
	revision := int64(len(history.held) + 1)
	if err := insertRevision(t.Context(), tx, history.group, revision, "History", nil, MembershipDigest(endpoints, enrolments), endpoints, history.owner, time.Now(), enrolments, true); err != nil {
		return err
	}
	history.held = append(history.held, [2][]uuid.UUID{endpoints, enrolments})
	_, err := tx.Exec(t.Context(), `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, history.group, revision)
	return err
}

func (history *groupHistory) revise(t *testing.T, endpoints, enrolments []uuid.UUID) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), history.h.ApplicationPool(), func(tx pgx.Tx) error {
		return history.write(t, tx, endpoints, enrolments)
	}); err != nil {
		t.Fatal(err)
	}
}

// check reads every revision back.
func (history *groupHistory) check(t *testing.T) {
	t.Helper()
	for index, held := range history.held {
		var got [2][]uuid.UUID
		if err := history.h.ApplicationPool().QueryRow(t.Context(), `SELECT
			ARRAY(SELECT endpoint_id FROM device_group_memberships WHERE group_id=$1 AND revision=$2),
			ARRAY(SELECT enrolment_id FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=$2)`, history.group, index+1).Scan(&got[0], &got[1]); err != nil {
			t.Fatal(err)
		}
		for kind := range got {
			if want, have := slices.Clone(held[kind]), got[kind]; !slices.Equal(sortedMembers(want), sortedMembers(have)) {
				t.Fatalf("revision %d, kind %d: %d members read back, want %d", index+1, kind, len(have), len(want))
			}
		}
	}
}

func sortedMembers(ids []uuid.UUID) []uuid.UUID {
	slices.SortFunc(ids, func(left, right uuid.UUID) int { return strings.Compare(left.String(), right.String()) })
	return ids
}

// One device that joins must not store the other members again (#4804).
func TestAGroupStoresOnlyWhatChanged(t *testing.T) {
	t.Parallel()
	const devices = 40
	history := newGroupHistory(t, devices)
	// Count rows reaching INSERT, including any that would be discarded by
	// unique-index conflict handling before they reached the table.
	admin := history.h.AdminPool()
	if _, err := admin.Exec(t.Context(), `
		CREATE SEQUENCE membership_attempts;
		GRANT USAGE ON SEQUENCE membership_attempts TO brewmdm_app;
		CREATE FUNCTION count_membership_attempt() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM nextval('membership_attempts');
			RETURN NEW;
		END;
		$$;
		CREATE TRIGGER count_attempt BEFORE INSERT ON device_group_membership_spans
			FOR EACH ROW EXECUTE FUNCTION count_membership_attempt();
		CREATE TRIGGER count_attempt BEFORE INSERT ON device_group_enrolment_membership_spans
			FOR EACH ROW EXECUTE FUNCTION count_membership_attempt();`); err != nil {
		t.Fatal(err)
	}
	for joined := 1; joined <= devices; joined++ {
		history.revise(t, history.endpoints[:joined], history.enrolments[:joined])
	}
	history.check(t)
	var tables []string
	if err := history.h.AdminPool().QueryRow(t.Context(), `SELECT array_agg(relname::text) FROM pg_class
		WHERE relkind='r' AND relname ~ '^device_group_(enrolment_)?membership'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	stored := 0
	for _, table := range tables {
		var rows int
		if err := history.h.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		stored += rows
	}
	if stored != 2*devices {
		t.Fatalf("%d members that joined one at a time are stored as %d rows", 2*devices, stored)
	}
	var attempts int
	if err := admin.QueryRow(t.Context(), `SELECT last_value FROM membership_attempts`).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != stored {
		t.Fatalf("adding %d members tried %d inserts, want one per join", stored, attempts)
	}
}

// Whatever joins, leaves, comes back or is emptied, each revision reads back as
// it was written.
func TestEveryGroupRevisionReadsBackAsWritten(t *testing.T) {
	t.Parallel()
	const seed = 4804
	random := rand.New(rand.NewPCG(seed, seed)) // #nosec G404 -- a repeatable test sequence.
	history := newGroupHistory(t, 12)
	pick := func(from []uuid.UUID) []uuid.UUID {
		var chosen []uuid.UUID
		for _, id := range from {
			if random.IntN(2) == 0 {
				chosen = append(chosen, id)
			}
		}
		return chosen
	}
	for revision := range 60 {
		if revision%9 == 8 {
			history.revise(t, nil, nil)
			continue
		}
		history.revise(t, pick(history.endpoints), pick(history.enrolments))
	}
	history.check(t)
}

// A server from before the spans can answer for some seconds during a
// deployment. Each write it knows must fail whole, also the one that empties a
// group, where it writes no member at all.
func TestAServerFromBeforeTheSpansCannotLoseAMember(t *testing.T) {
	t.Parallel()
	history := newGroupHistory(t, 2)
	history.revise(t, history.endpoints, history.enrolments)
	const oldRevision = `INSERT INTO device_group_revisions (group_id,revision,name_snapshot,description_snapshot,membership_digest,created_by_user_id,created_at,protected_target_eligible)
		VALUES ($1,$2,'History',NULL,sha256('old'),$3,now(),true)`
	for name, write := range map[string]func(pgx.Tx) error{
		"next revision": func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), oldRevision, history.group, 3, history.owner)
			return err
		},
		"first revision with a member": func(tx pgx.Tx) error {
			group := uuid.New()
			if _, err := tx.Exec(t.Context(), `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Old server',1,$2,now(),now())`, group, history.owner); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(t.Context(), oldRevision, group, 1, history.owner); err != nil {
				t.Fatal(err)
			}
			_, err := tx.Exec(t.Context(), `INSERT INTO device_group_memberships (group_id,revision,endpoint_id) SELECT $1,1,unnest($2::uuid[])`, group, history.endpoints)
			return err
		},
	} {
		if err := pgx.BeginFunc(t.Context(), history.h.ApplicationPool(), write); err == nil {
			t.Errorf("%s: the old write was accepted", name)
		}
	}
	history.check(t)
	var groups, revisions int
	if err := history.h.AdminPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM device_groups),(SELECT count(*) FROM device_group_revisions)`).Scan(&groups, &revisions); err != nil || groups != 1 || revisions != 2 {
		t.Fatalf("groups=%d revisions=%d after the refused writes (%v)", groups, revisions, err)
	}
}

// The server may add to a group and end a membership at the newest revision. It
// may not change what an earlier revision held.
func TestTheServerCannotRewriteGroupHistory(t *testing.T) {
	t.Parallel()
	history := newGroupHistory(t, 2)
	history.revise(t, history.endpoints, history.enrolments)
	history.revise(t, history.endpoints[:1], history.enrolments[:1])
	for _, statement := range []string{
		`UPDATE device_group_membership_spans SET removed_revision=3 WHERE group_id=$1`,
		`UPDATE device_group_enrolment_membership_spans SET removed_revision=3 WHERE group_id=$1`,
		`DELETE FROM device_group_membership_spans WHERE group_id=$1`,
		`DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1`,
		`DELETE FROM device_group_memberships WHERE group_id=$1`,
		`SELECT end_device_group_memberships($1,2,NULL,NULL)`,
		`SELECT end_device_group_memberships($1,4,NULL,NULL)`,
	} {
		if _, err := history.h.ApplicationPool().Exec(t.Context(), statement, history.group); err == nil {
			t.Errorf("the server may run %s", statement)
		}
	}
	history.check(t)
}
