package report

import (
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

func TestTitlePatchPositionDoesNotTurnRequestsIntoInstalls(t *testing.T) {
	now := time.Date(2026, time.January, 22, 12, 0, 0, 0, time.UTC)
	admitted, release := now.Add(-49*time.Hour), "2.0"
	title := pkgcatalogue.TitlePatchEvidence{LatestAdmittedVersion: &release, FirstAdmittedAt: &admitted}
	attempt := &pkgcatalogue.Attempt{QueuedAt: now, RevisionID: "fixture-revision", Delivery: appinstall.DeliveryStatus{
		Queued: appinstall.QueuedFact{Command: "answered"}, Acknowledgement: appinstall.AcknowledgeFact{State: "acknowledged", At: &now},
	}}
	limits := observation.Limits{VersionComponents: 4, VersionComponentDigits: 4}
	for _, test := range []struct {
		name, state, installed, reason, desired, catalogue string
		days                                               any
	}{
		{"pinned but behind", "reported", "1.0", "", "matches", "older", int64(2)},
		{"old relative to both", "reported", "0.9", "", "older", "older", int64(2)},
		{"newer", "reported", "3.0", "", "newer", "newer", nil},
		{"required but missing", "absent", "", "", "required-missing", "required-missing", nil},
		{"incomparable", "reported", "beta", "", "incomparable", "incomparable", nil},
		{"stale match", "stale", "1.0", "", "unknown", "unknown", nil},
		{"unknown", "unknown", "", "", "unknown", "unknown", nil},
		{"ineligible", "unknown", "", "missing-issued-rights", "not-applicable", "not-applicable", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := pkgcatalogue.TitlePatchTarget{
				Desired:          &pkgcatalogue.DesiredRevision{RevisionID: "fixture-revision", TargetVersion: "1.0"},
				IneligibleReason: test.reason, InventoryState: test.state, ObservedAt: &now, Attempt: attempt,
			}
			if test.installed != "" {
				target.InstalledVersion = &test.installed
			}
			r := titlePatchTargetRow(title, target, now, limits)
			if r["desiredPosition"] != test.desired || r["cataloguePosition"] != test.catalogue || r["daysBehindCatalogue"] != test.days {
				t.Fatalf("unexpected position or admission clock: %v", r)
			}
			if r["acknowledgementState"] != "acknowledged" || (r["confirmedInstalledAt"] != nil) != (test.desired == "matches") || r["policyDeadlineState"] != "unknown" {
				t.Fatalf("acknowledgement must not imply an install or a known deadline: %v", r)
			}
		})
	}
}

func TestBrewPackageRowCountsUpToDateAndOutdatedSeparately(t *testing.T) {
	r := brewPackageRow("cask", "homebrew/cask/example", 5, 2, []string{"1.0", "1.1"}, []string{"1.1"})
	if r["kind"] != "brew-package" || r["devicesInstalled"] != int64(5) || r["upToDateDevices"] != int64(3) || r["outdatedDevices"] != int64(2) ||
		r["installedVersions"] != "1.0; 1.1" || r["latestKnownVersion"] != "1.1" {
		t.Fatalf("unexpected package row: %v", r)
	}
	if r := brewPackageRow("formula", "homebrew/core/example", 1, 0, nil, []string{"1", "2"}); r["latestKnownVersion"] != nil {
		t.Fatalf("disagreeing latest versions must not pick one: %v", r)
	}
}

func TestIOSAppRowsKeepUnknownUpdateStateApartFromUpToDate(t *testing.T) {
	r := iosAppRow("com.example.managed", "Managed", 5, 2, 1, []string{"1.0", "1.1"})
	if r["kind"] != "ios-app" || r["devicesInstalled"] != int64(5) || r["upToDateDevices"] != int64(2) || r["outdatedDevices"] != int64(1) ||
		r["updateUnknownDevices"] != int64(2) || r["installedVersions"] != "1.0; 1.1" {
		t.Fatalf("unexpected app row: %v", r)
	}
	at := time.Date(2026, time.January, 22, 12, 0, 0, 0, time.UTC)
	d := iosAppDeviceRow("com.example.managed", "Managed", "11111111-1111-4111-8111-111111111111", "", "unknown", at)
	if d["kind"] != "ios-app-device" || d["installedVersion"] != nil || d["updateState"] != "unknown" || d["observedAt"] != "2026-01-22T12:00:00Z" {
		t.Fatalf("unexpected device row: %v", d)
	}
}

func TestTitlePatchAbsenceAndPendingNeedACurrentDesiredRevision(t *testing.T) {
	now := time.Date(2026, time.January, 22, 12, 0, 0, 0, time.UTC)
	admitted := "2.0"
	title := pkgcatalogue.TitlePatchEvidence{LatestAdmittedVersion: &admitted}
	target := pkgcatalogue.TitlePatchTarget{
		InventoryState: "absent",
		ObservedAt:     &now,
		Attempt:        &pkgcatalogue.Attempt{RevisionID: "old", Outcome: "in-progress", QueuedAt: now},
	}
	if detail := titlePatchTargetRow(title, target, now, observation.Limits{}); detail["desiredPosition"] != "unknown" || detail["deliveryPending"] != false {
		t.Fatalf("absence with no approved target is not a missing desired version: %+v", detail)
	}
	target.Desired = &pkgcatalogue.DesiredRevision{RevisionID: "current", TargetVersion: "2.0"}
	if detail := titlePatchTargetRow(title, target, now, observation.Limits{}); detail["desiredPosition"] != "required-missing" || detail["deliveryPending"] != false || detail["attemptRevisionId"] != "old" {
		t.Fatalf("the previous revision's attempt remains visible but is not pending for the desired revision: %+v", detail)
	}
}

func TestTitlePatchCSVExportsPopulationAndTreatsTitlesAsText(t *testing.T) {
	document := Document{Type: TitlePatch, Rows: []Row{row("title", "title", "\t＝1", "eligibleMacs", 2, "pinnedMatches", 1)}}
	raw, err := documentCSV(document)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(records) != 2 || len(records[1]) != 54 {
		t.Fatalf("title CSV records = %q, error = %v", records, err)
	}
	for key, want := range map[string]string{"kind": "title", "title": "'\t＝1", "eligibleMacs": "2", "pinnedMatches": "1"} {
		if i := slices.Index(records[0], key); i < 0 || records[1][i] != want {
			t.Fatalf("title CSV lost %s = %q: %q", key, want, records)
		}
	}
}
