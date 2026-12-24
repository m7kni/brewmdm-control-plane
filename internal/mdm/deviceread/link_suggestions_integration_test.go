package deviceread

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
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
		if _, err := service.LinkSuggestions(ctx, resolutionSession(t, h, role), LinkSuggestionQuery{}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s read: %v", role, err)
		}
	}
	page, err := service.LinkSuggestions(ctx, admin, LinkSuggestionQuery{})
	rows := page.Items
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
	page, err = service.LinkSuggestions(ctx, resolutionSession(t, h, "owner"), LinkSuggestionQuery{})
	rows = page.Items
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
	// A page must keep the complete claimant set even when unrelated
	// inventory exceeds the service's identity read bound.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id, serial_number)
		VALUES ('other-one','other-one'), ('other-two','other-two')`); err != nil {
		t.Fatal(err)
	}
	small, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 2)
	if err != nil {
		t.Fatal(err)
	}
	boundedPage, err := small.LinkSuggestions(ctx, admin, LinkSuggestionQuery{})
	bounded := boundedPage.Items
	if err != nil || len(bounded) != 1 {
		t.Fatalf("unrelated Macs prevented link review: rows=%d err=%v", len(bounded), err)
	}
	if got, err := json.Marshal(bounded[0]); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("bounded review changed the claimants or their order: %v", err)
	}
	for _, query := range []LinkSuggestionQuery{{DeviceID: agent}, {DeviceID: second}, {EnrolmentID: enrolment}} {
		page, err := small.LinkSuggestions(ctx, admin, query)
		if err != nil || len(page.Items) != 1 || page.NextCursor != "" {
			t.Fatalf("single record: %v %v", page, err)
		}
		if data, err := json.Marshal(page.Items[0]); err != nil || !bytes.Equal(data, raw) {
			t.Fatal("single-record review lost a competing claimant")
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version)
		VALUES ('other-mac', E'\tSerial ', 'Mac1','macOS','14')`); err != nil {
		t.Fatal(err)
	}
	if page, err := small.LinkSuggestions(ctx, admin, LinkSuggestionQuery{DeviceID: agent}); err != nil || len(page.Items) != 0 {
		t.Fatalf("ambiguous MDM tuple offered: %v %v", page, err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id='other-mac'`); err != nil {
		t.Fatal(err)
	}
	// Stale unresolved channels still advance the scan. The one real
	// conflict sorts after this full, now empty page.
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `WITH channels AS (
      INSERT INTO mdm_devices (device_channel_id)
      SELECT 'former-'||n FROM generate_series(1,$1::integer) AS n RETURNING device_channel_id
    ), enrolled AS (
      INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,last_seen_at)
      SELECT gen_random_uuid(),device_channel_id,device_channel_id,'device','topic','magic','aa',true,1,clock_timestamp() FROM channels RETURNING device_channel_id
    )
    INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at)
    SELECT gen_random_uuid(),device_channel_id,'conflict','none','{}',sha256('fixture'),clock_timestamp() FROM enrolled`, limits.PageItems); err != nil {
		t.Fatal(err)
	}
	firstPage, err := small.LinkSuggestions(ctx, admin, LinkSuggestionQuery{})
	if err != nil || len(firstPage.Items) != 0 || firstPage.NextCursor == "" {
		t.Fatalf("empty first page: %+v %v", firstPage, err)
	}
	after, err := base64.RawURLEncoding.DecodeString(firstPage.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	lastPage, err := small.LinkSuggestions(ctx, admin, LinkSuggestionQuery{After: string(after)})
	if err != nil || len(lastPage.Items) != 1 || lastPage.NextCursor != "" || lastPage.Items[0].EnrolmentID != enrolment {
		t.Fatalf("last page: %+v %v", lastPage, err)
	}
	conflict := uuid.Nil
	if _, err := small.ResolveReviewedCorrelation(ctx, admin, "review-mac", &second, &conflict, "choose-second-claimant"); err != nil {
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
	if page, err := service.LinkSuggestions(ctx, admin, LinkSuggestionQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("verified link offered for review: %+v %v", page.Items, err)
	}
}
