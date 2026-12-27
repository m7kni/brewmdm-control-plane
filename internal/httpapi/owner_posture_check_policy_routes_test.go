package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

func fakeCheckPolicy(id string, request posture.CheckPolicyRequest, revision int) posture.CheckPolicy {
	return posture.CheckPolicy{ID: id, Name: request.Name, Platform: "macos", Revision: revision, RuleIDs: request.RuleIDs, GraceDays: request.GraceDays, NotifyUserDuringGrace: request.NotifyUserDuringGrace, Groups: []posture.CheckPolicyGroup{}, CreatedAt: postureRouteNow, UpdatedAt: postureRouteNow}
}

func (s *postureRouteService) ListCheckPolicies(context.Context, auth.Session) (posture.CheckPolicyList, error) {
	return posture.CheckPolicyList{Platforms: []posture.PlatformChecks{{Platform: "macos", Checks: []posture.CheckEntry{{ID: "firewall", Fact: "firewall-enabled", Collected: true}}}}, Policies: []posture.CheckPolicy{}}, s.err
}

func (s *postureRouteService) CheckPolicy(_ context.Context, _ auth.Session, id string) (posture.CheckPolicyDetail, error) {
	return posture.CheckPolicyDetail{CheckPolicy: fakeCheckPolicy(id, posture.CheckPolicyRequest{Name: "Baseline", RuleIDs: []string{"firewall"}}, 1), History: []posture.CheckPolicyRevision{}}, s.err
}

func (s *postureRouteService) CreateCheckPolicy(_ context.Context, _ auth.Session, request posture.CheckPolicyRequest) (posture.CheckPolicy, error) {
	s.policyRequests = append(s.policyRequests, request)
	return fakeCheckPolicy(uuid.NewString(), request, 1), s.err
}

func (s *postureRouteService) UpdateCheckPolicy(_ context.Context, _ auth.Session, id string, request posture.CheckPolicyRequest) (posture.CheckPolicy, error) {
	s.policyRequests = append(s.policyRequests, request)
	return fakeCheckPolicy(id, request, request.ExpectedRevision+1), s.err
}

func (s *postureRouteService) RetireCheckPolicy(_ context.Context, _ auth.Session, id string, expected int) (posture.CheckPolicy, error) {
	policy := fakeCheckPolicy(id, posture.CheckPolicyRequest{Name: "Baseline", RuleIDs: []string{"firewall"}}, expected+1)
	policy.Retired = true
	return policy, s.err
}

func TestPostureCheckPolicyRoutesAcceptRestrictedBundleIDs(t *testing.T) {
	t.Parallel()
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	bundles := `"restrictedBundleIds":["com.example.App","com.example.app"]`
	create := `{"name":"Phones","platform":"ios","ruleIds":["restricted-apps"],"groupIds":[],` + bundles + `}`
	revise := `{"expectedRevision":1,"name":"Phones","ruleIds":["restricted-apps"],"groupIds":[],` + bundles + `}`
	for _, fixture := range []struct{ path, body string }{
		{postureCheckPoliciesPath, create},
		{postureCheckPoliciesPath + "/" + uuid.NewString() + "/revise", revise},
	} {
		r := updateLatestServe(router, updateLatestRequest(http.MethodPost, fixture.path, fixture.body, true))
		if r.Code != http.StatusOK {
			t.Fatalf("bundle ID list refused: %d %s", r.Code, r.Body.String())
		}
		request, err := json.Marshal(service.policyRequests[len(service.policyRequests)-1])
		if err != nil || !strings.Contains(string(request), bundles) {
			t.Fatalf("bundle ID list did not reach the service exactly: %s; %v", request, err)
		}
		bad := strings.ReplaceAll(fixture.body, `["com.example.App","com.example.app"]`, `[true]`)
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, fixture.path, bad, true)); r.Code != http.StatusBadRequest {
			t.Fatalf("malformed bundle ID list: %d", r.Code)
		}
	}
}

func TestPostureCheckPolicyRoutesValidateRemediationScriptField(t *testing.T) {
	t.Parallel()
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	scriptID, approvalID := uuid.NewString(), uuid.NewString()
	action := `"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":2,"approvalAssignmentId":"` + approvalID + `","retryCap":3}`
	create := `{"name":"Mac remediation","platform":"macos","ruleIds":["firewall"],"groupIds":[],` + action + `}`
	revise := `{"expectedRevision":1,"name":"Mac remediation","ruleIds":["firewall"],"groupIds":[],` + action + `}`
	for _, fixture := range []struct{ path, body string }{
		{postureCheckPoliciesPath, create},
		{postureCheckPoliciesPath + "/" + uuid.NewString() + "/revise", revise},
	} {
		r := updateLatestServe(router, updateLatestRequest(http.MethodPost, fixture.path, fixture.body, true))
		if r.Code != http.StatusOK {
			t.Fatalf("valid remediationScript refused: %d %s", r.Code, r.Body.String())
		}
		got := service.policyRequests[len(service.policyRequests)-1].RemediationScript
		if got == nil || got.ScriptID != scriptID || got.ScriptRevision != 2 || got.ApprovalAssignmentID != approvalID || got.RetryCap != 3 {
			t.Fatalf("decoded remediationScript = %+v", got)
		}
	}
	for name, body := range map[string]string{
		"missing approvalAssignmentId": `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":1,"retryCap":0}}`,
		"bad script uuid":              `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"nope","scriptRevision":1,"approvalAssignmentId":"` + approvalID + `","retryCap":0}}`,
		"zero scriptRevision":          `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":0,"approvalAssignmentId":"` + approvalID + `","retryCap":0}}`,
		"negative retryCap":            `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":1,"approvalAssignmentId":"` + approvalID + `","retryCap":-1}}`,
		"fractional retryCap":          `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":1,"approvalAssignmentId":"` + approvalID + `","retryCap":1.5}}`,
		"extra field":                  `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"remediationScript":{"scriptId":"` + scriptID + `","scriptRevision":1,"approvalAssignmentId":"` + approvalID + `","retryCap":1,"extra":true}}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, postureCheckPoliciesPath, body, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, r.Code)
		}
	}
}

func TestPostureCheckPolicyRoutesTakeStrictBodiesAndMapServiceFailures(t *testing.T) {
	t.Parallel()
	service := &postureRouteService{}
	router := postureRouter(t, service, 0)
	group, id := uuid.NewString(), uuid.NewString()
	create := `{"name":"Laptops","platform":"macos","ruleIds":["firewall","storage-encryption"],"groupIds":["` + group + `"]}`

	response := updateLatestServe(router, updateLatestRequest(http.MethodPost, postureCheckPoliciesPath, create, true))
	var created struct {
		SchemaVersion int                 `json:"schemaVersion"`
		Policy        posture.CheckPolicy `json:"policy"`
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &created) != nil || created.Policy.Name != "Laptops" || created.Policy.GraceDays != 0 || created.SchemaVersion != 1 {
		t.Fatalf("create: %d %s", response.Code, response.Body.String())
	}
	if got := service.policyRequests[0]; got.NotifyUserDuringGrace || got.Platform != "macos" || len(got.RuleIDs) != 2 || len(got.GroupIDs) != 1 || got.GroupIDs[0] != group {
		t.Fatalf("service request = %+v", got)
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, postureCheckPoliciesPath, "", true)); r.Code != http.StatusOK {
		t.Fatalf("list: %d %s", r.Code, r.Body.String())
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, "/api/v1/posture/check-policies/"+id, "", true)); r.Code != http.StatusOK {
		t.Fatalf("read: %d %s", r.Code, r.Body.String())
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodGet, "/api/v1/posture/check-policies/not-a-uuid", "", true)); r.Code != http.StatusBadRequest {
		t.Fatalf("read with a bad id: %d", r.Code)
	}
	revise := `{"expectedRevision":3,"name":"Laptops","ruleIds":["firewall"],"groupIds":[],"graceDays":2,"notifyUserDuringGrace":true}`
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, "/api/v1/posture/check-policies/"+id+"/revise", revise, true)); r.Code != http.StatusOK {
		t.Fatalf("revise: %d %s", r.Code, r.Body.String())
	}
	if got := service.policyRequests[1]; got.ExpectedRevision != 3 || got.GroupIDs == nil || len(got.GroupIDs) != 0 || got.GraceDays != 2 || !got.NotifyUserDuringGrace {
		t.Fatalf("revise request = %+v", got)
	}
	if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, "/api/v1/posture/check-policies/"+id+"/retire", `{"expectedRevision":4}`, true)); r.Code != http.StatusOK {
		t.Fatalf("retire: %d %s", r.Code, r.Body.String())
	}
	for name, body := range map[string]string{
		"missing groups":     `{"name":"A","platform":"macos","ruleIds":["firewall"]}`,
		"extra field":        `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"note":"x"}`,
		"rules not array":    `{"name":"A","platform":"macos","ruleIds":"firewall","groupIds":[]}`,
		"numeric group":      `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[1]}`,
		"null rules":         `{"name":"A","platform":"macos","ruleIds":null,"groupIds":[]}`,
		"fractional grace":   `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"graceDays":0.5}`,
		"negative grace":     `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"graceDays":-1}`,
		"non-boolean notice": `{"name":"A","platform":"macos","ruleIds":["firewall"],"groupIds":[],"notifyUserDuringGrace":"true"}`,
	} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, postureCheckPoliciesPath, body, true)); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.Code)
		}
	}
	for name, body := range map[string]string{"zero": `{"expectedRevision":0}`, "string": `{"expectedRevision":"1"}`, "missing": `{}`} {
		if r := updateLatestServe(router, updateLatestRequest(http.MethodPost, "/api/v1/posture/check-policies/"+id+"/retire", body, true)); r.Code != http.StatusBadRequest {
			t.Errorf("retire %s: %d", name, r.Code)
		}
	}
	keyed := updateLatestRequest(http.MethodPost, postureCheckPoliciesPath, create, true)
	keyed.Header.Set("Idempotency-Key", "synthetic-check-policy-key-1")
	if r := updateLatestServe(router, keyed); r.Code != http.StatusBadRequest {
		t.Fatalf("an Idempotency-Key: %d", r.Code)
	}
	if len(service.policyRequests) != 2 {
		t.Fatalf("invalid requests reached the service: %d", len(service.policyRequests))
	}
	for err, status := range map[error]int{posture.ErrInvalidInput: http.StatusBadRequest, posture.ErrForbidden: http.StatusForbidden, posture.ErrNotFound: http.StatusNotFound, posture.ErrConflict: http.StatusConflict, posture.ErrCohortGroupNotStatic: http.StatusConflict, posture.ErrUnavailable: http.StatusServiceUnavailable} {
		if r := updateLatestServe(postureRouter(t, &postureRouteService{err: err}, 0), updateLatestRequest(http.MethodPost, postureCheckPoliciesPath, create, true)); r.Code != status {
			t.Errorf("%v: %d", err, r.Code)
		}
	}
}
