package cohort

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestLatestDeviceGroupPreviewAndResolutionAgree(t *testing.T) {
	t.Parallel()
	s, h, owner, _, overlap := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	standard := additionalRoleTarget(t, h, owner, "laptop")
	fallback := additionalRoleTarget(t, h, owner, "server")
	latest, err := softwareupdate.NewLatestOwner(pool, s)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	manager := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets})
	create := func(name string, enrolments ...uuid.UUID) string {
		t.Helper()
		var members []string
		for _, enrolment := range enrolments {
			var id string
			if err := pool.QueryRow(ctx, `SELECT c.agent_device_id::text FROM mdm_agent_device_correlations c JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, enrolment).Scan(&id); err != nil {
				t.Fatal(err)
			}
			members = append(members, id)
		}
		digest := sha256.Sum256([]byte(name))
		result, err := manager.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: members, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
		if err != nil {
			t.Fatal(err)
		}
		return result.Group.ID
	}
	pilot := create("Pilot ring", overlap)
	broad := create("Broad ring", overlap, standard)
	set := func(scope, body string) softwareupdate.LatestRoleState {
		t.Helper()
		// Exercise the production writer while keeping the test runnable on the
		// unfixed tree, whose request type has no group priority member yet.
		var request softwareupdate.LatestSetRequest
		if err := json.Unmarshal([]byte(body), &request); err != nil {
			t.Fatal(err)
		}
		request.Role = scope
		result, err := latest.Set(ctx, owner, request)
		if err != nil {
			t.Fatalf("save intent for scope %s: %v", scope, err)
		}
		return result
	}
	set(pilot, `{"GroupPriority":20,"Intent":{"delayDays":2,"deadlineTime":"18:00:00","majorUpgrades":"include"}}`)
	set(broad, `{"GroupPriority":10,"Intent":{"delayDays":9,"deadlineTime":"19:00:00","majorUpgrades":"exclude"}}`)
	set("server", `{"Intent":{"delayDays":12,"deadlineTime":"20:00:00"}}`)
	set("laptop", `{"Intent":{"delayDays":13,"deadlineTime":"21:00:00"}}`)

	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	for _, enrolment := range []uuid.UUID{overlap, standard, fallback} {
		var channel string
		if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
			t.Fatal(err)
		}
		if err := engine.Enable(ctx, enrolment, "synthetic-group-update"); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
			SignerCertificateDER: seedStatusSigner(t, h, channel), Endpoint: "status", Data: []byte(`{"StatusItems":{"softwareupdate.device-id":"J700AP","device.operating-system.version":"27.0"},"Errors":[]}`)}); err != nil {
			t.Fatal(err)
		}
	}
	const date = "2006-01-02"
	now := time.Now().UTC()
	raw := []byte(fmt.Sprintf(`{"AssetSets":{"macOS":[{"ProductVersion":"27.1","Build":"26B100","PostingDate":%q,"ExpirationDate":%q,"SupportedDevices":["J700AP"]},{"ProductVersion":"28.1","Build":"27B100","PostingDate":%q,"ExpirationDate":%q,"SupportedDevices":["J700AP"]},{"ProductVersion":"29.1","Build":"28B100","PostingDate":%q,"ExpirationDate":%q,"SupportedDevices":["J701AP"]}]}}`,
		now.AddDate(0, 0, -1).Format(date), now.AddDate(0, 1, 0).Format(date), now.AddDate(0, 0, -1).Format(date), now.AddDate(0, 1, 0).Format(date), now.AddDate(0, 0, -1).Format(date), now.AddDate(0, 1, 0).Format(date)))
	snapshot := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,response_status,content_type,body,body_sha256,parser_version,fetched_at) VALUES($1,$3,200,'application/json',$2,sha256($2::bytea),1,clock_timestamp())`, snapshot, raw, softwareupdate.CatalogueURL); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET current_snapshot_id=$1,last_success_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_attempt_at=(SELECT fetched_at FROM mdm_software_update_catalogue_snapshots WHERE id=$1),next_attempt_at=(SELECT fetched_at+interval '24 hours' FROM mdm_software_update_catalogue_snapshots WHERE id=$1),last_error_code=NULL`, snapshot); err != nil {
		t.Fatal(err)
	}

	want := map[string]struct {
		member        uuid.UUID
		version, hour string
		delay         int
	}{pilot: {overlap, "28.1", "18:00:00", 2}, broad: {standard, "27.1", "19:00:00", 9}, "server": {fallback, "28.1", "20:00:00", 12}}
	check := func(label, scope string, groups []softwareupdate.LatestGroup) {
		t.Helper()
		expected, ok := want[scope]
		if !ok {
			if scope != "laptop" || len(groups) != 0 {
				t.Fatalf("%s %s: expected empty laptop default, got %+v", label, scope, groups)
			}
			return
		}
		if len(groups) != 1 || !slices.Equal(groups[0].DeviceIDs, []string{expected.member.String()}) {
			t.Fatalf("%s %s has wrong membership: %+v", label, scope, groups)
		}
		target := groups[0].Resolution.Effective
		if target == nil || target.ProductVersion != expected.version || target.DelayDays != expected.delay || len(target.Deadline) < 8 || target.Deadline[len(target.Deadline)-8:] != expected.hour {
			t.Fatalf("%s %s: wrong target %+v", label, scope, target)
		}
	}
	view, err := latest.View(ctx, owner)
	if err == nil {
		// The landed mobile default is advertised even without an intent. Check
		// it separately so the original comparator still sees every Mac scope.
		mobile := slices.IndexFunc(view.Roles, func(policy softwareupdate.LatestRoleState) bool {
			return policy.Role == "ios"
		})
		if mobile < 0 || view.Roles[mobile].Intent != nil || len(view.Roles[mobile].Groups) != 0 {
			t.Fatalf("expected a separate unset iPhone and iPad default: %+v", view.Roles)
		}
		view.Roles = slices.Delete(view.Roles, mobile, mobile+1)
	}
	if err != nil || !view.Complete || len(view.Roles) != 4 {
		t.Fatalf("intent preview incomplete: %+v (%v)", view, err)
	}
	for _, policy := range view.Roles {
		check("intent preview", policy.Role, policy.Groups)
	}
	preview, err := s.UpdatePreview(ctx, owner)
	if err != nil || !preview.Complete || len(preview.Latest) != 4 {
		t.Fatalf("fleet update preview incomplete: %+v (%v)", preview.Latest, err)
	}
	for _, policy := range preview.Latest {
		check("fleet preview", policy.Role, policy.Groups)
	}
	resolved, err := latest.Resolve(ctx, owner, softwareupdate.LatestResolveRequest{})
	if err != nil || len(resolved.Roles) != 4 {
		t.Fatalf("resolve: %+v (%v)", resolved, err)
	}
	for _, policy := range resolved.Roles {
		if policy.Outcome != softwareupdate.LatestOutcomeCommitted {
			t.Fatalf("resolve refused %+v", policy)
		}
		check("resolve", policy.Role, policy.Groups)
	}
	prepared, err := s.PrepareLatestPublication(ctx, owner, pilot, "28.1")
	if err != nil || prepared.Preview.Counts.Add != 1 || prepared.Target.ProductVersion != "28.1" || prepared.Target.DelayDays != 2 {
		t.Fatalf("existing publication preparation did not target pilot: %+v (%v)", prepared, err)
	}

	// Deactivation hands the overlap to the next matching assignment. A stale
	// hardware-group record cannot add it to the now-inactive pilot workload.
	set(pilot, `{"GroupPriority":0,"ExpectedRevision":1,"Intent":{"delayDays":2,"deadlineTime":"18:00:00"}}`)
	if _, err := s.Publish(ctx, owner, prepared.Preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("publication with moved priority should conflict, got %v", err)
	}
	prepared, err = s.PrepareLatestPublication(ctx, owner, pilot, "28.1")
	if err != nil || prepared.Preview.Counts.Add != 0 {
		t.Fatalf("inactive pilot scope still adds a device: %+v (%v)", prepared, err)
	}
	view, err = latest.View(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range view.Roles {
		switch policy.Role {
		case pilot:
			if len(policy.Groups) != 0 {
				t.Fatalf("inactive pilot still resolves: %+v", policy.Groups)
			}
		case broad:
			if len(policy.Groups) != 1 || len(policy.Groups[0].DeviceIDs) != 2 || !slices.Contains(policy.Groups[0].DeviceIDs, overlap.String()) {
				t.Fatalf("next matching group did not acquire pilot: %+v", policy.Groups)
			}
		}
	}
	set(pilot, `{"GroupPriority":10,"ExpectedRevision":2,"Intent":{"delayDays":2,"deadlineTime":"18:00:00"}}`)
	view, err = latest.View(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	matched := []string{}
	for _, policy := range view.Roles {
		for _, group := range policy.Groups {
			if slices.Contains(group.DeviceIDs, overlap.String()) {
				matched = append(matched, policy.Role)
			}
		}
	}
	if !slices.Equal(matched, []string{min(pilot, broad)}) {
		t.Fatalf("equal priorities did not choose the lowest UUID exactly once: %v", matched)
	}
}
