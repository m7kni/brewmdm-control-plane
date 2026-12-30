package pkgcatalogue_test

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
)

// Compare warm polls with the cost of decoding the same stored bytes in
// isolation. The latter is a reference cost, not instrumentation of the GET.
// Timings are diagnostic only, especially under the race detector.
func TestDefinitionPollStandingInventory(t *testing.T) {
	f := newDefinitionEvidenceFixture(t)
	router := f.appReportingRouter(t, reportingOrigin)
	f.answered(t, f.enrolment, f.send(t), "Acknowledged")
	replace := func(body map[string]any) {
		t.Helper()
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, f.enrolment.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, f.enrolment, body)
	}
	poll := func(held bool) time.Duration {
		t.Helper()
		start := time.Now()
		response := sendAppReporting(t, router, f.device, servedDefinitionScope, nil, http.StatusOK)
		elapsed := time.Since(start)
		page, err := definitionfiles.DecodeDefinitionFileScopePageV1(response.Body.Bytes())
		if err != nil || page.NextAfter != nil {
			t.Fatalf("want a complete scope page: %+v, %v", page, err)
		}
		if held {
			if len(page.Scopes) != 0 {
				t.Fatal("held Mac received a definition scope")
			}
		} else if len(page.Scopes) != 1 || page.Scopes[0].AttemptID != f.attempt.String() {
			t.Fatalf("want the sent definition attempt, got %+v", page.Scopes)
		}
		return elapsed
	}

	// The seed already supplied one unrelated app. Keep the same command,
	// pairing and scope while varying only the size of the current list.
	var smallHoldAllocs float64
	for _, size := range []int{1, 500} {
		last := "com.example.unrelated"
		if size > 1 {
			last = fmt.Sprintf("com.example.fixture%d", size-2)
			entries := make([]map[string]any, size-1)
			for i := range entries {
				entries[i] = tool("1.2.3")
				entries[i]["Identifier"] = fmt.Sprintf("com.example.fixture%d", i)
			}
			replace(apps(entries...))
		}
		var raw []byte
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT raw_payload FROM mdm_catalogue_inventory_receipts
 WHERE enrolment_id=$1 ORDER BY received_at DESC,queue_id DESC LIMIT 1`, f.enrolment).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		poll(false)
		const samples = 21
		var polls, decodes [samples]time.Duration
		for i := range polls {
			polls[i] = poll(false)
		}
		for i := range decodes {
			start := time.Now()
			list := observation.ReadInstalledList(raw)
			decodes[i] = time.Since(start)
			if state, _, _ := list.Observe(last, "CFBundleVersion", 64); state != "reported" {
				t.Fatalf("last app of %d missing from stored list: %s", size, state)
			}
		}
		slices.Sort(polls[:])
		slices.Sort(decodes[:])
		t.Logf("GET %s apps=%d bytes=%d samples=%d median_poll=%s median_standalone_decode=%s", servedDefinitionScope, size, len(raw), samples, polls[samples/2], decodes[samples/2])

		// On unchanged bytes the hold still queries Postgres, but should
		// not allocate even one dictionary per installed app again.
		allocs := warmHoldAllocs(t, f)
		if size == 1 {
			smallHoldAllocs = allocs
		} else if allocs-smallHoldAllocs >= float64(size-1) {
			t.Errorf("warm patcher hold still allocates per installed app: %.0f allocations for one, %.0f for %d", smallHoldAllocs, allocs, size)
		}
	}

	f.ageStandingInventory(t, f.enrolment, 7*24*time.Hour)
	poll(true)
	replace(apps())
	poll(false)
	replace(apps(ownPatcher()))
	poll(true)
	replace(apps())
	poll(false)
	// Seed exceptional stored bodies before the first poll of each new
	// receipt. Ordinarily the writer stores NULL for an insufficient answer.
	for _, receipt := range []struct {
		body    string
		padding int
	}{
		{"not a plist", 0},
		{`<plist version="1.0"><dict><key>InstalledApplicationList</key><array/></dict></plist>`, 16 << 20},
	} {
		replace(apps())
		f.exec(t, `UPDATE mdm_catalogue_inventory_receipts SET raw_payload=convert_to($2::text || repeat(' ', $3), 'UTF8')
 WHERE queue_id=(SELECT queue_id FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1 ORDER BY received_at DESC,queue_id DESC LIMIT 1)`, f.enrolment, receipt.body, receipt.padding)
		poll(true)
	}
	f.exec(t, `DELETE FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1`, f.enrolment)
	poll(true)
}

func warmHoldAllocs(t *testing.T, f definitionEvidenceFixture) float64 {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	return testing.AllocsPerRun(10, func() {
		held, err := observation.PatcherHeldTx(f.ctx, tx, f.enrolment)
		if err != nil || held {
			t.Fatalf("current inventory without patcher: held=%t, err=%v", held, err)
		}
	})
}
