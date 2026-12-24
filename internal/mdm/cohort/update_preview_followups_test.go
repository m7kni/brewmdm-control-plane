package cohort

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

func TestUpdatePreviewReadsBeyondOneDevicePage(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	// Extra devices need no policy or role evidence to appear in this read.
	for i := uint64(0); i < s.limits.PageItems; i++ {
		id := uuid.New()
		channel := "preview-page-" + id.String()
		if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, uuid.New()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1)`, id, channel); err != nil {
			t.Fatal(err)
		}
	}
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if uint64(len(view.Devices)) != s.limits.PageItems+1 || !view.Complete {
		t.Fatalf("page cap lost devices: count=%d complete=%v", len(view.Devices), view.Complete)
	}
	seen := map[string]bool{}
	for _, d := range view.Devices {
		if seen[d.ID] {
			t.Fatal("duplicate device")
		}
		seen[d.ID] = true
	}
	s.limits.Targets = s.limits.PageItems
	view, err = s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if uint64(len(view.Devices)) != s.limits.Targets || view.Complete {
		t.Fatalf("target bound not reported: count=%d complete=%v", len(view.Devices), view.Complete)
	}
}

func TestUpdatePreviewUsesBootstrapFactAgeBound(t *testing.T) {
	t.Parallel()
	s, h, owner, _, id := publicationFixture(t)
	seedBootstrapFact(t, s, id, "false")
	if _, err := h.AdminPool().Exec(t.Context(), `UPDATE mdm_inventory_facts SET observed_at=clock_timestamp()-($1::bigint * interval '1 second')-interval '1 second' WHERE enrolment_id=$2`, signedBound(s.limits.FactsMaxAgeSeconds), id); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if b := view.Devices[0].BootstrapToken; b.State != "unknown" || !b.BlocksEnforcement || b.Required != nil {
		t.Fatalf("stale not-required fact unblocks enforcement: %+v", b)
	}
}

func TestUpdatePreviewCatalogueLatestAttemptWiring(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	raw, err := os.ReadFile("../softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err = s.pool.Exec(t.Context(), `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at)VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp())`, id, raw, softwareupdate.CatalogueURL); err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(t.Context(), `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_attempt_at=(SELECT fetched_at+interval '1 hour' FROM mdm_software_update_catalogue_snapshots WHERE id=$1),next_attempt_at=(SELECT fetched_at+interval '25 hours' FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_error_code=NULL`, id); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if view.Catalogue.State != "unknown" {
		t.Fatalf("unfinished poll reported current: %+v", view.Catalogue)
	}
	for _, code := range []any{"transport", nil} {
		if _, err = s.pool.Exec(t.Context(), `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=last_success_at,next_attempt_at=last_success_at+interval '24 hours',last_error_code=$1`, code); err != nil {
			t.Fatal(err)
		}
		view, err = s.UpdatePreview(t.Context(), owner)
		if err != nil {
			t.Fatal(err)
		}
		expected := "current"
		if code != nil {
			expected = "unknown"
		}
		if view.Catalogue.State != expected {
			t.Fatalf("poll state: %+v", view.Catalogue)
		}
	}
}

func TestUpdatePreviewAndEnforcementWaitForCurrentCatalogueAfterClockCorrection(t *testing.T) {
	t.Parallel()
	s, h, owner, _, _ := publicationFixture(t)
	ctx := t.Context()
	latest, err := softwareupdate.NewLatestOwner(h.ApplicationPool(), s)
	if err != nil {
		t.Fatal(err)
	}
	intent := softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}
	if _, err := latest.Set(ctx, owner, softwareupdate.LatestSetRequest{Role: "laptop", Intent: intent}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	// A successful poll was stamped before the server clock moved back.
	id := uuid.New()
	var fetched time.Time
	if err := s.pool.QueryRow(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at)
 VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp()+interval '1 day') RETURNING fetched_at`, id, raw, softwareupdate.CatalogueURL).Scan(&fetched); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=$2,
 last_attempt_at=$2,next_attempt_at=$2::timestamptz+interval '24 hours',last_error_code=NULL`, id, fetched); err != nil {
		t.Fatal(err)
	}
	preview, err := s.UpdatePreview(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	view, err := latest.View(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Catalogue.State != "unknown" || view.Catalogue.State != "unknown" {
		t.Errorf("future snapshot in update preview %q and latest preview %q", preview.Catalogue.State, view.Catalogue.State)
	}
	if _, err := latest.Resolve(ctx, owner, softwareupdate.LatestResolveRequest{}); !errors.Is(err, softwareupdate.ErrLatestConflict) {
		t.Fatalf("resolution with a future catalogue returned %v, want conflict", err)
	}
}

func TestPreviewBootstrapAgeBoundary(t *testing.T) {
	t.Parallel()
	s, _, _, _, _ := publicationFixture(t)
	now := time.Now().UTC()
	age := secondsBound(s.limits.FactsMaxAgeSeconds)
	required := false
	for _, offset := range []time.Duration{0, time.Nanosecond, -time.Nanosecond} {
		observed := now.Add(-age).Add(offset)
		in := softwareupdate.PreviewInput{Now: now, BootstrapFactsMaxAge: age, Complete: true, Devices: []softwareupdate.DeviceInput{{ID: "d", BootstrapTokenRequired: &required, BootstrapFactObservedAt: &observed}}}
		b := softwareupdate.BuildPreview(in).Devices[0].BootstrapToken
		stale := offset < 0
		if (b.State == "unknown") != stale || b.BlocksEnforcement != stale {
			t.Fatalf("offset %s: %+v", offset, b)
		}
	}
	future := now.Add(time.Nanosecond)
	for _, observed := range []*time.Time{nil, &future} {
		in := softwareupdate.PreviewInput{Now: now, BootstrapFactsMaxAge: age, Devices: []softwareupdate.DeviceInput{{ID: "d", BootstrapTokenRequired: &required, BootstrapFactObservedAt: observed, BootstrapEscrowed: true}}}
		if b := softwareupdate.BuildPreview(in).Devices[0].BootstrapToken; b.State != "unknown" || !b.BlocksEnforcement || b.Required != nil {
			t.Fatalf("missing or future witness: %+v", b)
		}
	}
}

// Keep the byte bound on the actual result, including effective-only policies.
func TestUpdatePreviewBoundsEffectiveOnlyResponse(t *testing.T) {
	t.Parallel()
	s, _, owner, _, _ := publicationFixture(t)
	source := updateDeclaration(t, s.pool, softwareupdate.EnforcementDeclarationType, "com.example.preview.bytes", enforcementPayload("27.1", "2026-12-01T18:00:00"))
	request := Request{Workloads: []Proposal{updateProposal(source, "server")}}
	acceptRegression(t, s, owner, request, "")
	reviseUpdateDeclaration(t, s.pool, source, enforcementPayload("27.1", "2026-12-15T18:00:00"))
	held, err := s.Preview(t.Context(), owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Publish(t.Context(), owner, held.ID, "Retain the prior deadline for this device."); err != nil {
		t.Fatal(err)
	}
	view, err := s.UpdatePreview(t.Context(), owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Policies) != 2 {
		t.Fatalf("effective-only revision missing: %+v", view.Policies)
	}
	// Only this local baseline uses the shortest timestamp encoding. A later
	// database clock sample cannot evade the budget by trimming fractional zeros.
	view.AsOf = view.AsOf.Truncate(time.Second)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("encoded preview is empty")
	}
	s.limits.ResponseBytes = uint64(len(raw)) - 1
	// All stored update revision bodies are a conservative upper bound for
	// either source counter: head bodies alone, or head payloads plus retained
	// effective bodies. Keep the budget ABOVE that bound so only the final
	// encoded response guard can refuse this read.
	var sourceBytes int64
	if err := s.pool.QueryRow(t.Context(), `SELECT COALESCE(sum(octet_length(body::text)),0)::bigint FROM mdm_cohort_desired_revisions WHERE kind=$1`, string(UpdateWorkload)).Scan(&sourceBytes); err != nil {
		t.Fatal(err)
	}
	if sourceBytes < 0 || signedBound(s.limits.ResponseBytes) <= sourceBytes {
		t.Fatalf("response budget %d does not exceed source-body upper bound %d", s.limits.ResponseBytes, sourceBytes)
	}
	t.Logf("response budget=%d exceeds source-body upper bound=%d", s.limits.ResponseBytes, sourceBytes)
	_, err = s.UpdatePreview(t.Context(), owner)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("oversize response error=%v, want ErrUnavailable", err)
	}
}
