package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 067 starts at the exact 066 schema. mdm.enrolment.rebind-refused rows must
// name their subject's kind: rows written before it are backfilled
// ('enrolment' when the subject is an mdm_enrolments id, else
// 'device-channel'), the replaced check is validated, and a refusal without a
// valid subjectKind is refused while the channel-release admission is
// unchanged.
func TestRebindRefusedSubjectKindMigration067ExtendsExact066(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "067" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "066" {
		t.Fatal("067 requires immutable 066 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("067 predecessor is not the exact 066 schema")
	}
	kind := []byte("'certificateSha256', 'subjectKind'")
	if bytes.Contains(prior.SQL, kind) || !bytes.Contains(target.SQL, kind) {
		t.Fatal("067 is not the rebind refusal subject kind step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	// Pre-067 refusals of both kinds, written as the 066 guard wrote them.
	owner := h.MigrationPool()
	channel := "subject-kind-migration-" + uuid.NewString()
	enrolment := uuid.New()
	channelSubject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+channel))
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2, $2, 'device', 'com.apple.mgmt.test', 'magic', 'f00d', true, 1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	app := h.ApplicationPool()
	certificate := strings.Repeat("ab", 32)
	legacy := `{"schemaVersion":1,"reason":"foreign-lineage-held-channel","certificateSha256":"` + certificate + `"}`
	for _, subject := range []uuid.UUID{enrolment, channelSubject} {
		if _, err = app.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.enrolment.rebind-refused',$1,'2031-06-01T12:00:00Z',$2::jsonb)`, subject, legacy); err != nil {
			t.Fatalf("066 refusal row: %v", err)
		}
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 067 catalog differs from a fresh install")
	}
	for subject, want := range map[uuid.UUID]string{enrolment: "enrolment", channelSubject: "device-channel"} {
		var exact bool
		if err = owner.QueryRow(ctx, `SELECT data = $2::jsonb || jsonb_build_object('subjectKind',$3::text) FROM audit_events WHERE event_type='mdm.enrolment.rebind-refused' AND subject_id=$1`, subject, legacy, want).Scan(&exact); err != nil || !exact {
			t.Fatalf("backfilled refusal for %s: exact=%t err=%v, want the 066 keys plus subjectKind %q", subject, exact, err, want)
		}
	}
	var validated bool
	if err = owner.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='audit_events'::regclass AND conname='audit_events_mdm_channel_rebind_check'`).Scan(&validated); err != nil || !validated {
		t.Fatalf("067 rebind check validated=%t err=%v, want validated", validated, err)
	}

	user := uuid.New()
	if _, err = app.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	insert := func(event string, actor any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,'2031-06-01T12:00:00Z',$4::jsonb)`, event, actor, uuid.New(), data)
		return err
	}
	typed := strings.TrimSuffix(legacy, "}") + `,"subjectKind":"enrolment"}`
	released := `{"schemaVersion":1,"targetEnrolmentId":"` + enrolment.String() + `","enrolmentCount":1,"releasedAt":"2031-06-01T12:00:00Z"}`
	for _, admitted := range []string{typed, strings.Replace(typed, `"enrolment"`, `"device-channel"`, 1)} {
		if err = insert("mdm.enrolment.rebind-refused", nil, admitted); err != nil {
			t.Fatalf("typed refusal %s refused: %v", admitted, err)
		}
	}
	if err = insert("mdm.enrolment.channel-released", user, released); err != nil {
		t.Fatalf("channel release refused: %v", err)
	}
	for name, data := range map[string]string{
		"refusal without subjectKind": legacy,
		"refusal unknown subjectKind": strings.Replace(typed, `"enrolment"`, `"device"`, 1),
		"refusal numeric subjectKind": strings.Replace(typed, `"enrolment"`, `1`, 1),
		"refusal extra key":           strings.Replace(typed, `{"schemaVersion":1`, `{"schemaVersion":1,"udid":"x"`, 1),
	} {
		if err := insert("mdm.enrolment.rebind-refused", nil, data); err == nil {
			t.Errorf("%s: audit row admitted", name)
		}
	}
}
