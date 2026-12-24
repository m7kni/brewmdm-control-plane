package pkgcatalogue_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// unnamedApp is a row as macOS sends it for an app without a bundle identifier.
// Apple's schema for the command says that Identifier may be missing on macOS.
func unnamedApp() map[string]any {
	return map[string]any{"Name": "exampled", "BundleSize": 4096, "Installing": false}
}

func (f deliveryFixture) listApplications(t *testing.T, e uuid.UUID, body map[string]any) (stored bool) {
	t.Helper()
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, body)
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT raw_payload IS NOT NULL FROM mdm_catalogue_inventory_receipts
 WHERE enrolment_id=$1 ORDER BY received_at DESC,queue_id DESC LIMIT 1`, e).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

func TestInventoryReceiptKeepsAListWithAnUnnamedApp(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	if !f.listApplications(t, f.mac(t, 8191), apps(unnamedApp())) {
		t.Fatal("the receipt has no body, want the whole list")
	}
}

// The Mac's earlier list was refused. Its next one replaces that receipt.
func TestStandingAssignmentGoesAheadWithAnUnnamedApp(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	deliveriesAfter := func(body map[string]any) int {
		t.Helper()
		f.listApplications(t, e, body)
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		return f.deliveries(t, e)
	}
	if got := deliveriesAfter(apps(map[string]any{"ShortVersion": "1.0"})); got != 0 {
		t.Fatalf("a malformed list queued %d deliveries, want none", got)
	}
	if got := deliveriesAfter(apps(unnamedApp())); got != 1 {
		t.Fatalf("the list with an unnamed app queued %d deliveries, want one", got)
	}
}

func TestRefusedApplicationListLogsWhy(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	var out bytes.Buffer
	f.ctx = obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&out, nil)))
	installing := unnamedApp()
	installing["Installing"] = true
	if f.listApplications(t, f.mac(t, 8191), apps(installing)) {
		t.Fatal("a list with an unnamed app still installing was kept")
	}
	var refusals []map[string]any
	for line := range strings.Lines(out.String()) {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["msg"] == "installed application list refused for standing assignments" {
			refusals = append(refusals, entry)
		}
	}
	if len(refusals) != 1 || refusals[0]["level"] != "WARN" || refusals[0]["reason"] != "installing-row-without-identifier" || refusals[0]["rows"] != 2.0 {
		t.Fatalf("log = %v, want one warning with the reason and two rows", refusals)
	}
	if strings.Contains(out.String(), "exampled") {
		t.Fatal("the log names an app")
	}
}
