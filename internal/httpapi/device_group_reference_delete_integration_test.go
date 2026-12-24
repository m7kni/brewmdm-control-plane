package httpapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestDeviceGroupDeleteHTTPRefusesOrdinaryRuleReference(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	service := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes,
		ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes,
		DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems})
	config := DeviceGroupRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: endpointTestOrigin,
		Assignments: groups.NewAssignmentReader(service, f.secrets), IngressBytes: limits.ResponseBytes,
		CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems}
	router := chi.NewRouter()
	if err := MountDeviceGroupRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	if err := MountDeviceGroupRuleRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	f.router = router
	create := func(name string) string {
		t.Helper()
		key, body := sha256.Sum256([]byte(name)), sha256.Sum256([]byte("body-"+name))
		created, err := service.Create(f.ctx, groups.CreateInput{UserID: assignmentOwner, SessionID: assignmentSession, Name: name,
			IdempotencyDigest: key[:], RequestFingerprint: body[:]})
		if err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	source, dependent := create("Rule reference source"), create("Rule reference dependent")
	sourcePath := "/api/v1/device-groups/" + source
	rulePath := "/api/v1/device-groups/" + dependent + "/rule"
	rule := fmt.Sprintf(`{"any":[{"predicate":{"fact":"platform","op":"equals","value":"macos"}},{"not":{"predicate":{"fact":"device_group","op":"present","value":%q}}}]}`, source)
	if saved := f.request(http.MethodPost, rulePath, rule); saved.Code != http.StatusOK {
		t.Fatalf("save ordinary group rule: %d %s", saved.Code, saved.Body)
	}
	response := f.request(http.MethodDelete, sourcePath, "")
	var refusal struct {
		Error string `json:"error"`
	}
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &refusal) != nil || refusal.Error != "group-in-use" {
		t.Fatalf("delete referenced source = %d %s; want 409 group-in-use", response.Code, response.Body)
	}
	read, err := service.Read(f.ctx, assignmentOwner, assignmentSession, source)
	if err != nil || read.Revision.Revision != 1 {
		t.Fatalf("refused delete changed the published source: revision=%d, err=%v", read.Revision.Revision, err)
	}
	audits := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='device-group.deleted' AND subject_id=$1`, source).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := audits(); n != 0 {
		t.Fatalf("refused deletion wrote %d deletion audits", n)
	}
	if saved := f.request(http.MethodPost, rulePath, `{"predicate":{"fact":"platform","op":"equals","value":"macos"}}`); saved.Code != http.StatusOK {
		t.Fatalf("remove reference from rule: %d %s", saved.Code, saved.Body)
	}
	if deleted := f.request(http.MethodDelete, sourcePath, ""); deleted.Code != http.StatusNoContent {
		t.Fatalf("delete with no remaining reference = %d %s; want 204", deleted.Code, deleted.Body)
	}
	if n := audits(); n != 1 {
		t.Fatalf("successful deletion wrote %d deletion audits; want one", n)
	}
	if result := f.request(http.MethodGet, sourcePath, ""); result.Code != http.StatusNotFound {
		t.Fatalf("read after committed deletion = %d %s; want 404", result.Code, result.Body)
	}
}
