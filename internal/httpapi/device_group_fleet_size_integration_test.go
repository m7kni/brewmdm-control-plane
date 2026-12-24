package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// One static group holds a whole fleet: it is made, changed, read back and
// exported with the bounds the server runs with, in a number of statements that
// does not depend on how many devices it has.
func TestStaticGroupHoldsAWholeFleet(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	const fleet = 5000
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	tally := &statementTally{}
	statements := func() (total int) {
		tally.mu.Lock()
		defer tally.mu.Unlock()
		for _, count := range tally.counts {
			total += count
		}
		return total
	}
	poolConfig := f.h.ApplicationPool().Config()
	poolConfig.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(f.ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	maximum := uint64(fleetconfig.ServerLimits().MaximumTargets) // #nosec G115 -- a positive count from the limits authority.
	service := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: maximum})
	router := chi.NewRouter()
	if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: endpointTestOrigin,
		IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: maximum}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$2,clock_timestamp(),'macos','/opt/homebrew' FROM generate_series(1,$1::integer) AS number`, fleet, assignmentOwner)
	var ids []string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT array_agg(id::text ORDER BY id) FROM managed_endpoints WHERE name LIKE 'Fleet Mac %'`).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	send := func(path, key, name string, members []string, expected *uint64, want int) (string, uint64, int) {
		t.Helper()
		fields := map[string]any{"name": name, "endpointIds": members}
		if expected != nil {
			fields["expectedRevision"] = *expected
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		request := endpointSecretOwnerRequest(http.MethodPost, path, string(body)).WithContext(f.ctx)
		request.Header.Set("Idempotency-Key", key)
		response, before, start := httptest.NewRecorder(), statements(), time.Now()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s with %d devices = %d %.300s, want %d", name, len(members), response.Code, response.Body, want)
		}
		var answer struct {
			Result struct {
				Group struct {
					ID string `json:"id"`
				} `json:"group"`
				Revision struct {
					Revision    uint64   `json:"revision"`
					EndpointIDs []string `json:"endpointIds"`
				} `json:"revision"`
			} `json:"result"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || len(answer.Result.Revision.EndpointIDs) != len(members) {
			t.Fatalf("%s lists %d devices, want %d (%v)", name, len(answer.Result.Revision.EndpointIDs), len(members), err)
		}
		took := time.Since(start)
		count := statements() - before
		t.Logf("%s: %d devices, %d statements, %s", name, len(members), count, took)
		return answer.Result.Group.ID, answer.Result.Revision.Revision, count
	}
	groupsPath := "/api/v1/device-groups"
	small, smallRevision, smallCreate := send(groupsPath, "small-create", "Small", ids[:2], nil, http.StatusCreated)
	_, _, smallRevise := send(groupsPath+"/"+small+"/revisions", "small-revise", "Small", ids[:3], &smallRevision, http.StatusOK)
	group, revision, largeCreate := send(groupsPath, "large-create", "Large", ids[:fleet-1], nil, http.StatusCreated)
	_, _, largeRevise := send(groupsPath+"/"+group+"/revisions", "large-revise", "Large", ids, &revision, http.StatusOK)
	if largeCreate != smallCreate {
		t.Errorf("making the large group took %d statements, the small one %d", largeCreate, smallCreate)
	}
	if largeRevise != smallRevise {
		t.Errorf("changing the large group took %d statements, the small one %d", largeRevise, smallRevise)
	}

	request := endpointSecretOwnerRequest(http.MethodGet, groupsPath+"/"+group, "").WithContext(f.ctx)
	request.Body = nil
	request.Header.Del("Content-Type")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var detail groups.CurrentDetail
	if response.Code != http.StatusOK || response.Header().Get(endpointMembersIncompleteHeader) != "" ||
		json.Unmarshal(response.Body.Bytes(), &detail) != nil || len(detail.Result.EndpointMembers) != fleet {
		t.Fatalf("read of the large group = %d, %d bytes, %d devices", response.Code, response.Body.Len(), len(detail.Result.EndpointMembers))
	}

	reads, err := fleetconfig.NewService(pool, fleetconfig.ServerLimits())
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: "22222222-2222-4222-8222-222222222222", UserID: assignmentOwner, Scope: auth.GeneralSession}
	export := func(id string) int {
		t.Helper()
		before, start := statements(), time.Now()
		exported, err := reads.ExportBrowser(f.ctx, session, fleetconfig.ExportRequest{SourceRevision: strings.Repeat("a", 40),
			Scope: fleetconfig.Scope{Mode: "partial", Keys: []string{"imported-staticgroup-" + id}}})
		if err != nil || len(exported.Files) != 1 {
			t.Fatalf("export of one group = %d files, %v", len(exported.Files), err)
		}
		count := statements() - before
		t.Logf("export: %d bytes, %d statements, %s", len(exported.Files[0].ContentBase64), count, time.Since(start))
		return count
	}
	if smallExport, largeExport := export(small), export(group); largeExport != smallExport {
		t.Errorf("exporting the large group took %d statements, the small one %d", largeExport, smallExport)
	}
}
