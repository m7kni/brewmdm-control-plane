package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The session elevation audit step (#1664) is located by content, so a
// compose-time renumbering keeps this proof. Its exact predecessor refuses both
// the Activation Lock window reveal and session.elevation.ended; the successor
// admits only their closed shapes, keeps every historical row, and equals a
// fresh install.
func TestSessionElevationAuditMigrationAdmitsTheWindowRevealAndEndNow(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const marker = "audit_events_session_elevation_check"
	index := -1
	for i := range current.Steps {
		if i == 0 {
			continue
		}
		before, after := fpSnapshotSource(t, current, i), current
		if i+1 < len(current.Steps) {
			after = fpSnapshotSource(t, current, i+1)
		}
		if !bytes.Contains(before.SQL, []byte(marker)) && bytes.Contains(after.SQL, []byte(marker)) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable step introduces the session elevation audit")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if current.Steps[index-1].ToDigest != prior.HexDigest() || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("session elevation audit step does not chain from its exact predecessor")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	actor, subject, escrow := uuid.New(), uuid.New(), uuid.New()
	app, admin := h.ApplicationPool(), h.MigrationPool()
	if _, err = admin.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insert := func(eventType string, user, device, subject any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, eventType, user, device, subject, data)
		return err
	}
	refused := func(stage string, err error, constraint string) {
		t.Helper()
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || constraint != "" && violation.ConstraintName != constraint {
			t.Fatalf("%s: err=%v, want check violation %s", stage, err, constraint)
		}
	}
	const revealed, ended = "mdm.activation-lock.bypass-code-revealed", "session.elevation.ended"
	reveal := func(stepUp string) string {
		return `{"schemaVersion":1,"escrowId":"` + escrow.String() + `","escrowGeneration":null,"escrowCurrent":true,"reasonCode":"device_recovery","stepUp":"` + stepUp + `"}`
	}
	// The predecessor: the ceremony reveal is admitted and becomes the
	// historical row; the window reveal and End now have no truthful row.
	if err = insert(revealed, actor, nil, subject, reveal("per-reveal-assertion")); err != nil {
		t.Fatalf("predecessor refused the ceremony reveal: %v", err)
	}
	refused("predecessor window reveal", insert(revealed, actor, nil, subject, reveal("step-up-window")), "audit_events_mdm_activation_lock_check")
	refused("predecessor End now", insert(ended, actor, nil, subject, `{"schemaVersion":1}`), "")
	history := func() (row string) {
		t.Helper()
		if err := admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(event) ORDER BY id)::text FROM audit_events AS event WHERE event_type=$1 AND data->>'stepUp'='per-reveal-assertion'`, revealed).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := history()

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated session elevation audit catalog differs from a fresh install")
	}
	if after := history(); after != before {
		t.Fatalf("historical reveal changed: before %s, after %s", before, after)
	}

	for _, stepUp := range []string{"step-up-window", "per-reveal-assertion"} {
		if err = insert(revealed, actor, nil, subject, reveal(stepUp)); err != nil {
			t.Fatalf("successor refused step-up %s: %v", stepUp, err)
		}
	}
	for _, stepUp := range []string{"", "session", "fresh-native-owner", "step-up-window "} {
		refused("step-up "+stepUp, insert(revealed, actor, nil, subject, reveal(stepUp)), "audit_events_mdm_activation_lock_check")
	}
	refused("window reveal carrying a code", insert(revealed, actor, nil, subject, reveal("step-up-window")[:len(reveal("step-up-window"))-1]+`,"bypassCode":"X"}`), "audit_events_mdm_activation_lock_check")
	refused("window reveal with no actor", insert(revealed, nil, nil, subject, reveal("step-up-window")), "audit_events_mdm_activation_lock_check")

	if err = insert(ended, actor, nil, subject, `{"schemaVersion":1}`); err != nil {
		t.Fatalf("successor refused End now: %v", err)
	}
	const check = "audit_events_session_elevation_check"
	refused("End now without an actor", insert(ended, nil, nil, subject, `{"schemaVersion":1}`), check)
	refused("End now without a session", insert(ended, actor, nil, nil, `{"schemaVersion":1}`), check)
	// Older unnamed checks may refuse a device actor first.
	refused("End now by a device", insert(ended, nil, actor, subject, `{"schemaVersion":1}`), "")
	refused("End now with a device beside the user", insert(ended, actor, uuid.New(), subject, `{"schemaVersion":1}`), "")
	for _, data := range []string{`{}`, `{"schemaVersion":2}`, `{"schemaVersion":"1"}`, `{"schemaVersion":null}`, `{"schemaVersion":1,"token":"x"}`, `[]`, `null`, `1`} {
		refused("End now data "+data, insert(ended, actor, nil, subject, data), check)
	}
	// Every other event keeps its exact admission.
	refused("unlisted sibling", insert("session.elevation.started", actor, nil, subject, `{"schemaVersion":1}`), "")
	if err = insert("user.authenticated", actor, nil, actor, `{}`); err != nil {
		t.Fatalf("predecessor event refused: %v", err)
	}
	refused("predecessor shape", insert("user.authenticated", actor, nil, actor, `{"schemaVersion":1}`), "")
}
