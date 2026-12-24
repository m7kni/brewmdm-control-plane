package httpapi

import (
	"net/http"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestMatchingExportKeepsCurrentMetadataAndReadAuthority(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	at := time.Now().UTC().Add(-time.Hour)
	first := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "First device", at)
	second := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "Second device", at.Add(time.Second))
	former := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "Former match", at.Add(2*time.Second))
	pool := f.h.ApplicationPool()
	for _, id := range []string{first, second} {
		if _, err := pool.Exec(f.ctx, `INSERT INTO device_details(device_id,asset_tag,updated_by_user_id,updated_at) VALUES ($1,'fixture-current',$2,$3)`, id, f.owner.UserID, at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,effective_until,assigned_by_user_id,recorded_at)
		VALUES (gen_random_uuid(),$1,'fixture-current',$3::timestamptz - interval '2 hours',$3::timestamptz - interval '1 hour',$2,$3)`, former, f.owner.UserID, at); err != nil {
		t.Fatal(err)
	}

	const path = "/api/v1/devices?sort=createdAt&direction=asc&search=fixture-current"
	request := f.browserRequest(http.MethodGet, path, nil)
	request.Header.Set("Accept", "text/csv")
	request.Header.Set("BrewMDM-Export-Columns", "id")
	response := f.serve(request)
	if response.Code != http.StatusOK || response.Body.String() != "id\n"+first+"\n"+second+"\n" || response.Header().Get("BrewMDM-Export-Rows") != "2" || response.Header().Get("BrewMDM-Export-Capped") != "false" {
		t.Fatalf("current metadata export = %d %v %q", response.Code, response.Header(), response.Body.String())
	}
	fleet := f.mint("fleet:read")
	mixed := bearerRequest(http.MethodGet, "/api/v1/devices", fleet)
	addBrowserSessionCredentials(mixed, f.creds.SessionToken, f.creds.CSRFToken)
	before := f.reads.Load()
	for _, request := range []*http.Request{
		f.browserRequest(http.MethodGet, path+"&cursor=fixture-cursor", nil),
		f.browserRequest(http.MethodGet, "/api/v1/devices?search=%", nil),
		bearerRequest(http.MethodGet, path, fleet),
		mixed,
	} {
		request.Header.Set("Accept", "text/csv")
		if response := f.serve(request); response.Code != http.StatusBadRequest {
			t.Fatalf("invalid export framing gave %d, want 400", response.Code)
		}
	}
	if f.reads.Load() != before {
		t.Fatal("a refused export reached the device read")
	}
	var jobs int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM materialized_export_jobs WHERE created_by_user_id=$1`, f.owner.UserID).Scan(&jobs); err != nil || jobs != 0 {
		t.Fatalf("matching export created a materialised job: jobs=%d, err=%v", jobs, err)
	}
}
