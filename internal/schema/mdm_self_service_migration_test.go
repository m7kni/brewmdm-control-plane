package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The managed-package self-service step (#1573), applied to the exact schema
// its predecessor produced. Renumbering the step at landing updates these
// two constants with it.
const (
	selfServiceMigrationID         = "169"
	selfServiceSnapshotPredecessor = "2b7e58cf2316744ff7385a64bc0006398b29d4ba1f9f0d26be58e6b6bc75842c"
)

// An upgrade equals a fresh install, the four restated audit checks keep every
// predecessor clause, and only a well-formed self-service fact is admitted: a
// device actor on a request and nowhere else.
func TestMDMSelfServiceMigrationCarriesEveryAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == selfServiceMigrationID })
	if index < 0 || current.Steps[index].FromDigest != selfServiceSnapshotPredecessor {
		t.Fatalf("migration %s is missing or starts elsewhere", selfServiceMigrationID)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()
	restated := []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check", "audit_events_check2"}
	definitions := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, name := range restated {
			var definition string
			if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = $1`, name).Scan(&definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			out[name] = definition
		}
		return out
	}
	before := definitions()

	actor, device, subject := uuid.New(), uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id) VALUES($1,'self-service mac','test','active',clock_timestamp(),$2)`, device, actor); err != nil {
		t.Fatal(err)
	}
	insert := func(event string, user, dev any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, event, user, dev, subject, data)
		return err
	}
	id := func() string { return uuid.NewString() }
	request := fmt.Sprintf(`"schemaVersion":1,"source":"signed-package","itemId":%q,"offerId":%q,"revisionId":%q,"localUid":501`, id(), id(), id())
	owner := fmt.Sprintf(`"schemaVersion":1,"sessionId":%q`, id())
	offer := fmt.Sprintf(`%s,"offerId":%q,"groupId":%q,"approval":"required"`, owner, id(), id())
	type fact struct {
		event     string
		user, dev any
		data      string
	}
	valid := map[string]fact{
		"waiting":   {"mdm.self-service.requested", nil, device, `{` + request + `,"approval":"required"}`},
		"queued":    {"mdm.self-service.requested", nil, device, `{` + request + `,"approval":"not-required","deliveryId":"` + id() + `"}`},
		"offer":     {"mdm.self-service.offer-set", actor, nil, `{` + offer + `,"versionPolicy":"follow-approved"}`},
		"withdrawn": {"mdm.self-service.offer-withdrawn", actor, nil, `{` + owner + `,"offerId":"` + id() + `"}`},
		"approved":  {"mdm.self-service.approved", actor, nil, `{` + owner + `,"deliveryId":"` + id() + `"}`},
		"rejected":  {"mdm.self-service.rejected", actor, nil, `{` + owner + `}`},
	}
	wantCheck := func(name string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Errorf("%s = %v; want a CHECK violation", name, err)
		}
	}
	for name, f := range valid {
		wantCheck("predecessor "+name, insert(f.event, f.user, f.dev, f.data))
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	squash := func(value string) string { return strings.Join(strings.Fields(value), " ") }
	for name, definition := range definitions() {
		kept := slices.DeleteFunc(strings.Split(definition, "\n"), func(line string) bool { return strings.Contains(line, "'mdm.self-service.requested'::text") })
		if squash(strings.Join(kept, "\n")) != squash(before[name]) {
			t.Errorf("%s lost or changed a predecessor clause", name)
		}
	}
	for name, f := range valid {
		if err := insert(f.event, f.user, f.dev, f.data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, f := range map[string]fact{
		"request without a device":            {"mdm.self-service.requested", nil, nil, valid["waiting"].data},
		"request by a user":                   {"mdm.self-service.requested", actor, device, valid["waiting"].data},
		"waiting request naming a delivery":   {"mdm.self-service.requested", nil, device, `{` + request + `,"approval":"required","deliveryId":"` + id() + `"}`},
		"unapproved request without delivery": {"mdm.self-service.requested", nil, device, `{` + request + `,"approval":"not-required"}`},
		"approval by a device":                {"mdm.self-service.approved", nil, device, valid["approved"].data},
		"approval without a delivery":         {"mdm.self-service.approved", actor, nil, `{` + owner + `}`},
		"rejection carrying a reason":         {"mdm.self-service.rejected", actor, nil, `{` + owner + `,"reason":"x"}`},
		"rejection naming no session":         {"mdm.self-service.rejected", actor, nil, `{"schemaVersion":1}`},
		"rejection with no schema version":    {"mdm.self-service.rejected", actor, nil, `{"sessionId":"` + id() + `"}`},
		"fixed offer without a revision":      {"mdm.self-service.offer-set", actor, nil, `{` + offer + `,"versionPolicy":"fixed"}`},
		"offer without a version policy":      {"mdm.self-service.offer-set", actor, nil, `{` + offer + `}`},
		"another event with a device actor":   {"mdm.package-catalogue.item-created", actor, device, `{}`},
	} {
		wantCheck(name, insert(f.event, f.user, f.dev, f.data))
	}
}
