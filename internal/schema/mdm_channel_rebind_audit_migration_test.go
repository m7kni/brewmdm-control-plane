package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 063 starts at the exact 062 schema. It adds the Owner channel-release
// receipts and admits exactly two closed audit events, mdm.enrolment.rebind-refused
// (server actor) and mdm.enrolment.channel-released (Owner actor), while every
// pre-existing audit admission rule keeps refusing what it refused before.
func TestChannelRebindAuditMigration063ExtendsExact062(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "063" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "062" {
		t.Fatal("063 requires immutable 062 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("063 predecessor is not the exact 062 schema")
	}
	if bytes.Contains(prior.SQL, []byte("mdm_device_channel_release_receipts")) || !bytes.Contains(target.SQL, []byte("CREATE TABLE mdm_device_channel_release_receipts")) {
		t.Fatal("063 is not the channel rebind audit step")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated 063 catalog differs from a fresh install")
	}
	app := h.ApplicationPool()
	owner := uuid.New()
	if _, err = app.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	certificate := strings.Repeat("ab", 32)
	subject := uuid.New()
	target2 := uuid.New().String()
	insert := func(event string, actor any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,'2031-06-01T12:00:00Z',$4::jsonb)`, event, actor, subject, data)
		return err
	}
	refused := `{"schemaVersion":1,"reason":"foreign-lineage-held-channel","certificateSha256":"` + certificate + `"}`
	released := `{"schemaVersion":1,"targetEnrolmentId":"` + target2 + `","enrolmentCount":2,"releasedAt":"2031-06-01T12:00:00Z"}`
	if err = insert("mdm.enrolment.rebind-refused", nil, refused); err != nil {
		t.Fatalf("closed rebind refusal refused: %v", err)
	}
	if err = insert("mdm.enrolment.channel-released", owner, released); err != nil {
		t.Fatalf("closed channel release refused: %v", err)
	}
	for name, row := range map[string]struct {
		event string
		actor any
		data  string
	}{
		"refusal with user actor":     {"mdm.enrolment.rebind-refused", owner, refused},
		"refusal other reason":        {"mdm.enrolment.rebind-refused", nil, strings.Replace(refused, "foreign-lineage-held-channel", "other", 1)},
		"refusal short digest":        {"mdm.enrolment.rebind-refused", nil, strings.Replace(refused, certificate, "abcd", 1)},
		"refusal extra key":           {"mdm.enrolment.rebind-refused", nil, strings.Replace(refused, `{"schemaVersion":1`, `{"schemaVersion":1,"udid":"x"`, 1)},
		"release without actor":       {"mdm.enrolment.channel-released", nil, released},
		"release zero count":          {"mdm.enrolment.channel-released", owner, strings.Replace(released, `"enrolmentCount":2`, `"enrolmentCount":0`, 1)},
		"release fractional count":    {"mdm.enrolment.channel-released", owner, strings.Replace(released, `"enrolmentCount":2`, `"enrolmentCount":1.5`, 1)},
		"release nil target":          {"mdm.enrolment.channel-released", owner, strings.Replace(released, target2, "00000000-0000-0000-0000-000000000000", 1)},
		"release missing releasedAt":  {"mdm.enrolment.channel-released", owner, strings.Replace(released, `,"releasedAt":"2031-06-01T12:00:00Z"`, "", 1)},
		"unknown event still refused": {"mdm.enrolment.invented", owner, released},
	} {
		if err := insert(row.event, row.actor, row.data); err == nil {
			t.Errorf("%s: audit row admitted", name)
		}
	}
	for _, statement := range []string{`UPDATE mdm_device_channel_release_receipts SET enrolment_count=1`, `DELETE FROM mdm_device_channel_release_receipts`} {
		if _, err = app.Exec(ctx, statement); err == nil {
			t.Fatalf("application role may run %q", statement)
		}
	}
}
