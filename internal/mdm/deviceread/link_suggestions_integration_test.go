package deviceread

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestLinkSuggestionsShowBothRecordsAndEveryClaimant(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := context.Background()
	admin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('review-mac','serial','Mac1','macOS','14.0.0')`); err != nil {
		t.Fatal(err)
	}
	enrolment := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,last_seen_at) VALUES($1,'review-mac','review-mac','device','topic','magic','aa',true,1,clock_timestamp())`, enrolment); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"operator", "auditor"} {
		if _, err := service.LinkSuggestions(ctx, resolutionSession(t, h, role)); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s read: %v", role, err)
		}
	}
	rows, err := service.LinkSuggestions(ctx, admin)
	if err != nil || len(rows) != 1 || rows[0].Status != "high" || rows[0].DeviceChannelID != "review-mac" || len(rows[0].Agents) != 1 {
		t.Fatalf("suggestions: %+v %v", rows, err)
	}
	mac, first := rows[0].Enrolment, rows[0].Agents[0]
	if mac.SerialNumber != "serial" || mac.OSVersion != "14.0.0" || mac.LastContactAt == nil || mac.EnrolledAt.IsZero() || first.SerialNumber != "SERIAL" || first.DeviceID != agent || first.OSVersion != "14.0" || first.EnrolledAt.IsZero() {
		t.Fatalf("comparison: %+v", rows)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET name='first-agent' WHERE id=$1`, agent); err != nil {
		t.Fatal(err)
	}
	second := resolutionAgent(t, h, admin.UserID)
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err = service.LinkSuggestions(ctx, resolutionSession(t, h, "owner"))
	if err != nil || len(rows) != 1 || rows[0].Status != "conflict" || len(rows[0].Agents) != 2 {
		t.Fatalf("claimants: %+v %v", rows, err)
	}
	// A conflict has no linked agent. The console opens it by enrolment ID.
	raw, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	var link struct {
		EnrolmentID uuid.UUID `json:"enrolmentId"`
		Agents      []struct {
			LastReportAt time.Time `json:"lastReportAt"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(raw, &link); err != nil || link.EnrolmentID != enrolment {
		t.Fatalf("conflict does not identify its MDM enrolment: %v", err)
	}
	if len(link.Agents) != 2 || link.Agents[0].LastReportAt.IsZero() || link.Agents[1].LastReportAt.IsZero() {
		t.Fatal("missing the last report for a claimant")
	}
	seen := map[uuid.UUID]bool{}
	for _, claimant := range rows[0].Agents {
		seen[claimant.DeviceID] = true
	}
	if !seen[agent] || !seen[second] {
		t.Fatalf("claimants: %+v", rows)
	}
	if _, err := service.ResolveReviewedCorrelation(ctx, admin, "review-mac", nil, &agent, "old-suggestion-rejected"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale suggestion: %v", err)
	}
	conflict := uuid.Nil
	if _, err := service.ResolveReviewedCorrelation(ctx, admin, "review-mac", &second, &conflict, "choose-second-claimant"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveReviewedCorrelation(ctx, admin, "review-mac", nil, &conflict, "stale-conflict-rejected"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale rejection: %v", err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var selected uuid.UUID
	var separate bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT agent_device_id,
 EXISTS (SELECT 1 FROM managed_endpoints WHERE id=$1 AND status='active')
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations WHERE agent_device_id=$1)
 FROM mdm_agent_device_correlations WHERE device_channel_id='review-mac' AND status='verified'`, agent).Scan(&selected, &separate); err != nil || selected != second || !separate {
		t.Fatalf("chosen agent linked=%t, other agent separate=%t, err=%v", selected == second, separate, err)
	}
	if rows, err := service.LinkSuggestions(ctx, admin); err != nil || len(rows) != 0 {
		t.Fatalf("verified link offered for review: %+v %v", rows, err)
	}
}
