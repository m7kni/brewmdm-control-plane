package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// With the limits that the server runs with, a campaign for the most devices it
// may have is accepted and its answer fits, named one by one or as a group that
// it leaves many devices out of. One device more is refused and nothing is
// saved.
func TestOwnerCampaignRoutesServeAWholeFleet(t *testing.T) {
	// The maximum-size write and its readbacks share one fixture deadline.
	// Give them the postmaster to themselves, including both refusals.
	f := newEndpointAuditFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	full := int(campaign.MaximumTargets()) // #nosec G115 -- the limits authority bounds the count.
	groupService := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems})
	router := chi.NewRouter()
	if err := MountOwnerCampaignRoutes(router, NewOwnerCampaignRoutesConfig(auth.NewStore(pool), NewOwnerCampaignService(campaign.NewStore(pool, command.NewStore(pool)), groupService), endpointTestOrigin, limits)); err != nil {
		t.Fatal(err)
	}

	f.exec(t, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,decode('04'||repeat('00',64),'hex'),sha256('root'),1,decode(repeat('00',12),'hex'),decode(repeat('00',32),'hex'),decode(repeat('00',16),'hex'),'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`)
	f.exec(t, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,clock_timestamp(),1,'fixture',sha256('fixture'))`, assignmentOwner)
	f.exec(t, `UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	// As many Linux devices as Macs: a campaign leaves them out of a group.
	f.exec(t, `CREATE TABLE fixture_fleet AS SELECT number,platform,gen_random_uuid() AS id FROM generate_series(1,$1::integer) AS number CROSS JOIN (VALUES ('macos'),('linux')) AS platforms(platform)`, full+1)
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT id,platform||' '||number,'test','active',$1,clock_timestamp(),platform,CASE platform WHEN 'macos' THEN '/opt/homebrew' ELSE '/home/linuxbrew/.linuxbrew' END FROM fixture_fleet`, assignmentOwner)
	f.exec(t, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) SELECT gen_random_uuid(),id,1,convert_to(id::text,'UTF8'),'active',clock_timestamp() FROM fixture_fleet WHERE platform='macos'`)
	f.exec(t, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		SELECT id,1,1,1,clock_timestamp(),sha256(convert_to('effective'||id,'UTF8')),sha256(convert_to('envelope'||id,'UTF8')),'transport',sha256(convert_to('transport'||id,'UTF8')) FROM fixture_fleet WHERE platform='macos'`)
	f.exec(t, `ANALYZE`)
	var macs []string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT array_agg(id::text ORDER BY number) FROM fixture_fleet WHERE platform='macos'`).Scan(&macs); err != nil {
		t.Fatal(err)
	}
	group := func(macs, linux int) map[string]any {
		t.Helper()
		id := uuid.NewString()
		f.exec(t, `WITH seeded AS (
			INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1::uuid,'Fleet '||$1::text,1,$2,clock_timestamp(),clock_timestamp()) RETURNING id
		) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Fleet',sha256('fleet'),$2,clock_timestamp() FROM seeded`, id, assignmentOwner)
		f.exec(t, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT $1,1,id FROM fixture_fleet WHERE number<=CASE platform WHEN 'macos' THEN $2::integer ELSE $3::integer END`, id, macs, linux)
		return map[string]any{"targetGroup": map[string]any{"groupId": id, "revision": 1}}
	}
	serve := func(request *http.Request, what string, want int) OwnerCampaignDetail {
		t.Helper()
		response, start := httptest.NewRecorder(), time.Now()
		router.ServeHTTP(response, request.WithContext(f.ctx))
		if response.Code != want {
			t.Fatalf("%s = %d %.300s, want %d", what, response.Code, response.Body, want)
		}
		t.Logf("%s: %d, %d of %d bytes, %s", what, response.Code, response.Body.Len(), limits.ResponseBytes, time.Since(start))
		var answer struct {
			Campaign OwnerCampaignDetail `json:"campaign"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		return answer.Campaign
	}
	create := func(what string, devices map[string]any, want int) OwnerCampaignDetail {
		t.Helper()
		body := map[string]any{"schemaVersion": protocol.OperationCampaignV1FormatVersion, "cumulativeStageBasisPoints": []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
			"operation": map[string]any{"kind": "homebrew-install", "target": map[string]any{"kind": "formula", "identity": "homebrew/core/sl"}}}
		for key, value := range devices {
			body[key] = value
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/operation-campaigns", string(raw))
		request.Header.Set("Idempotency-Key", uuid.NewString())
		return serve(request, what, want)
	}
	campaigns := func() (count int) {
		t.Helper()
		if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM operation_campaigns`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	var ids []string
	for _, fleet := range []struct {
		what        string
		devices     map[string]any
		macs, linux int
	}{
		{"300 Macs", map[string]any{"targetEndpointIds": macs[:300]}, 300, 0},
		{"every Mac", map[string]any{"targetEndpointIds": macs[:full]}, full, 0},
		{"a group half of Linux devices", group(full/2, full-full/2), full / 2, full - full/2},
	} {
		created := create(fleet.what, fleet.devices, http.StatusCreated)
		ids = append(ids, created.CampaignID)
		request := endpointSecretOwnerRequest(http.MethodGet, "/api/v1/operation-campaigns/"+created.CampaignID, "")
		request.Body = nil
		request.Header.Del("Content-Type")
		for _, answer := range []OwnerCampaignDetail{created, serve(request, "read "+fleet.what, http.StatusOK)} {
			skipped := 0
			if answer.TargetGroup != nil {
				skipped = len(answer.TargetGroup.SkippedTargets)
			}
			if len(answer.Targets) != fleet.macs || skipped != fleet.linux || answer.TargetCounts.Queued != uint64(fleet.macs) { // #nosec G115 -- a small positive count.
				t.Errorf("%s lists %d devices, %d of them queued, and %d left out, want %d and %d", fleet.what, len(answer.Targets), answer.TargetCounts.Queued, skipped, fleet.macs, fleet.linux)
			}
		}
		if fleet.what == "300 Macs" {
			// End one batch with a single failure, leaving the other queued.
			first := created.Children[0].OperationID
			f.exec(t, `UPDATE operation_targets SET state='failed',terminal_at=clock_timestamp(),terminal_disposition='failed'
				WHERE operation_id=$1 AND endpoint_id=(SELECT endpoint_id FROM operation_targets WHERE operation_id=$1 ORDER BY endpoint_id LIMIT 1)`, first)
			f.exec(t, `UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded'
				WHERE operation_id=$1 AND state='queued'`, first)
			updated := serve(request, "read after a failure", http.StatusOK)
			if len(updated.Children) != 2 {
				t.Fatalf("read after a failure: got %d batches, want two", len(updated.Children))
			}
			done, active := updated.Children[0], updated.Children[1]
			const batch = int64(protocol.OperationCommandOperationTargets)
			remaining := int64(fleet.macs) - batch
			if done.OperationID != first || done.State != "terminal" || done.TargetCounts != (OwnerOperationTargetCounts{Failed: 1, Succeeded: batch - 1}) ||
				active.State != "active" || active.TargetCounts != (OwnerOperationTargetCounts{Queued: remaining}) ||
				updated.TargetCounts != (OwnerCampaignTargetCounts{Failed: 1, Succeeded: uint64(batch - 1), Queued: uint64(remaining)}) { // #nosec G115 -- the second batch contains the remaining Macs.
				t.Errorf("campaign must attribute the failure to the finished batch and reconcile all 300 targets: %+v, %+v", updated.Children, updated.TargetCounts)
			}
		}
	}
	pages := chi.NewRouter()
	pageLimits := limits
	pageLimits.PageItems = 1
	if err := MountOwnerCampaignRoutes(pages, NewOwnerCampaignRoutesConfig(auth.NewStore(pool), NewOwnerCampaignService(campaign.NewStore(pool, command.NewStore(pool)), groupService), endpointTestOrigin, pageLimits)); err != nil {
		t.Fatal(err)
	}
	query := ""
	for i := len(ids) - 1; i >= 0; i-- {
		request := endpointSecretOwnerRequest(http.MethodGet, "/api/v1/operation-campaigns"+query, "")
		request.Body = nil
		request.Header.Del("Content-Type")
		response := httptest.NewRecorder()
		pages.ServeHTTP(response, request.WithContext(f.ctx))
		var page OwnerCampaignList
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].CampaignID != ids[i] || page.Items[0].Operation.Target.Identity != "homebrew/core/sl" || page.Items[0].CurrentStage != 1 || page.Items[0].StageCount != 1 {
			t.Fatalf("campaign list page %d = %d %.300s", i, response.Code, response.Body)
		}
		if i == 0 && page.NextCursor != nil || i > 0 && (page.NextCursor == nil || *page.NextCursor != ids[i]) {
			t.Fatalf("wrong next cursor on page %d", i)
		}
		query = "?cursor=" + ids[i]
	}
	saved := campaigns()
	create("one Mac too many", map[string]any{"targetEndpointIds": macs}, http.StatusBadRequest)
	create("a group with one Linux device too many", group(full, 1), http.StatusConflict)
	if got := campaigns(); got != saved {
		t.Errorf("%d refused campaigns were saved", got-saved)
	}
}
