package declarative

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestDDMModelErrorApplicationOrderAndCursorQuarantine(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	const clean = `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`
	const twoErrors = `{"StatusItems":{"device.model.family":"Mac"},"Errors":[{"StatusItem":"device.model.family"},{"StatusItem":"device.operating-system.family"}]}`
	apply := func(report string, want ...string) {
		t.Helper()
		if err := serveStatus(ctx, t, engine, id, report); err != nil {
			t.Fatal(err)
		}
		var paths []string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT model_target_error_paths FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&paths); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(paths, append([]string{}, want...)) {
			t.Fatalf("resolved errors=%v want=%v report=%s", paths, want, report)
		}
	}
	apply(clean)
	apply(twoErrors, modelFamilyPath, modelOSPath)
	apply(twoErrors, modelFamilyPath, modelOSPath) // immediate replay preserves both.
	apply(`{"StatusItems":{"package.list":[]},"Errors":[]}`, modelFamilyPath, modelOSPath)
	apply(`{"StatusItems":{"device.model.family":"Mac"},"Errors":[]}`, modelOSPath)
	apply(`{"StatusItems":{"device.operating-system.version":"26.9"},"Errors":[]}`, modelOSPath)
	target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
	if err != nil || target.Platform != "" || target.OSVersion != "" {
		t.Fatalf("cleaning one axis laundered the other: %+v err=%v", target, err)
	}
	apply(clean)
	// A -> B -> A uses current application order, not A's insertion time.
	apply(twoErrors, modelFamilyPath, modelOSPath)
	apply(clean)
	apply(twoErrors, modelFamilyPath, modelOSPath)
	// Error-free malformed replacement clears disposition, not unavailability.
	apply(`{"StatusItems":{"device.model.family":42},"Errors":[]}`, modelOSPath)
	apply(`{"StatusItems":{},"Errors":[],"FullReport":true}`)
	apply(clean)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET last_applied_report_id=NULL WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	// The missing cursor quarantines retained raw axes, including across later
	// applications. A version supplied cleanly cannot recover historical identity.
	apply(`{"StatusItems":{"device.operating-system.version":"27.0"},"Errors":[]}`, modelFamilyPath, modelIdentifierPath, modelOSPath)
	apply(`{"StatusItems":{"package.list":[]},"Errors":[]}`, modelFamilyPath, modelIdentifierPath, modelOSPath)
	target, err = validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
	if err != nil || target.OSVersion != "" {
		t.Fatalf("missing-cursor raw identity authorized version: %+v err=%v", target, err)
	}
	// The observer is the existing failure boundary. Every private/raw/cursor
	// effect must roll back together when it refuses a newly accepted report.
	var before []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(i) FROM mdm_declaration_status_ingest i WHERE enrolment_id=$1`, id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	failing := NewPostgresEngine(h.ApplicationPool(), false).WithProfileStatusObserver(func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, StatusProjection) error {
		return errors.New("observer refusal")
	})
	if err := serveStatus(ctx, t, failing, id, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS"},"Errors":[]}`); err == nil {
		t.Fatal("observer refusal committed")
	}
	var after []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(i) FROM mdm_declaration_status_ingest i WHERE enrolment_id=$1`, id).Scan(&after); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("observer failure changed errors/cursor: before=%s after=%s err=%v", before, after, err)
	}
	for _, paths := range [][]string{{"unregistered.axis"}, {modelFamilyPath, ""}, {modelFamilyPath, modelIdentifierPath, modelOSPath, modelVersionPath, modelVersionPath}} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_ingest SET model_target_error_paths=$2 WHERE enrolment_id=$1`, id, paths); err == nil {
			t.Fatalf("invalid private error set admitted: %v", paths)
		}
	}
}
