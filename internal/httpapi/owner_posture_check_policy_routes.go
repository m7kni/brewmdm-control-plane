package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

const (
	postureCheckPoliciesPath = "/api/v1/posture/check-policies"
	postureCheckPolicyPath   = "/api/v1/posture/check-policies/{policyId}"
	postureCheckRevisePath   = "/api/v1/posture/check-policies/{policyId}/revise"
	postureCheckRetirePath   = "/api/v1/posture/check-policies/{policyId}/retire"
)

var postureInventoryCheckSchema = strictRule{kind: strictObjectKind, object: strictObject{
	fields: map[string]strictRule{
		"name": {kind: strictString},
		"predicate": {kind: strictObjectKind, object: strictObject{
			fields:   map[string]strictRule{"fact": {kind: strictString}, "op": {kind: strictString}, "value": {kind: strictString}},
			required: required("fact", "op", "value"),
		}},
	},
	required: required("name", "predicate"),
}}

func decodeInventoryCheck(fields map[string]json.RawMessage) (*posture.InventoryCheckInput, bool) {
	raw, ok := fields["customCheck"]
	if !ok {
		return nil, true
	}
	var check posture.InventoryCheckInput
	if json.Unmarshal(raw, &check) != nil {
		return nil, false
	}
	return &check, true
}

var postureRemediationScriptSchema = strictRule{kind: strictObjectKind, object: strictObject{
	fields: map[string]strictRule{
		"scriptId":             {kind: strictString},
		"scriptRevision":       {kind: strictNumber},
		"approvalAssignmentId": {kind: strictString},
		"retryCap":             {kind: strictNumber},
	},
	required: required("scriptId", "scriptRevision", "approvalAssignmentId", "retryCap"),
}}

func decodeRemediationScript(fields map[string]json.RawMessage) (*posture.RemediationScript, bool) {
	raw, ok := fields["remediationScript"]
	if !ok {
		return nil, true
	}
	var action posture.RemediationScript
	if json.Unmarshal(raw, &action) != nil {
		return nil, false
	}
	if !canonicalid.Valid(action.ScriptID) || !canonicalid.Valid(action.ApprovalAssignmentID) || action.ScriptRevision < 1 || action.RetryCap < 0 {
		return nil, false
	}
	return &action, true
}

var postureCheckPolicyCreateSchema = strictObject{
	fields:   map[string]strictRule{"name": {kind: strictString}, "platform": {kind: strictString}, "restrictedBundleIds": {kind: strictStringArray}, "ruleIds": {kind: strictStringArray}, "groupIds": {kind: strictStringArray}, "minimumOSVersion": {kind: strictString}, "maximumOSVersion": {kind: strictString}, "graceDays": {kind: strictNumber}, "notifyUserDuringGrace": {kind: strictBoolean}, "customCheck": postureInventoryCheckSchema, "remediationScript": postureRemediationScriptSchema},
	required: required("name", "platform", "ruleIds", "groupIds"),
}

var postureCheckPolicyReviseSchema = strictObject{
	fields:   map[string]strictRule{"expectedRevision": {kind: strictNumber}, "name": {kind: strictString}, "restrictedBundleIds": {kind: strictStringArray}, "ruleIds": {kind: strictStringArray}, "groupIds": {kind: strictStringArray}, "minimumOSVersion": {kind: strictString}, "maximumOSVersion": {kind: strictString}, "graceDays": {kind: strictNumber}, "notifyUserDuringGrace": {kind: strictBoolean}, "customCheck": postureInventoryCheckSchema, "remediationScript": postureRemediationScriptSchema},
	required: required("expectedRevision", "name", "ruleIds", "groupIds"),
}

var postureCheckPolicyRetireSchema = strictObject{
	fields:   map[string]strictRule{"expectedRevision": {kind: strictNumber}},
	required: required("expectedRevision"),
}

func (r postureRoutes) mountCheckPolicies(router chi.Router) {
	router.Method(http.MethodGet, postureCheckPoliciesPath, agentOperation{authz.FleetRead, r.listCheckPolicies})
	router.Method(http.MethodGet, postureCheckPolicyPath, agentOperation{authz.FleetRead, r.readCheckPolicy})
	router.Method(http.MethodPost, postureCheckPoliciesPath, agentOperation{authz.IdentityManage, r.createCheckPolicy})
	router.Method(http.MethodPost, postureCheckRevisePath, agentOperation{authz.IdentityManage, r.reviseCheckPolicy})
	router.Method(http.MethodPost, postureCheckRetirePath, agentOperation{authz.IdentityManage, r.retireCheckPolicy})
}

func decodeStringArray(raw json.RawMessage) ([]string, bool) {
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, false
	}
	if values == nil {
		values = []string{}
	}
	return values, true
}

func decodeRestrictedBundleIDs(fields map[string]json.RawMessage) ([]string, bool) {
	if raw, present := fields["restrictedBundleIds"]; present {
		return decodeStringArray(raw)
	}
	return nil, true
}

func decodeOSVersionBounds(fields map[string]json.RawMessage) (posture.OSVersionBounds, bool) {
	var bounds posture.OSVersionBounds
	for key, version := range map[string]*string{"minimumOSVersion": &bounds.MinimumOSVersion, "maximumOSVersion": &bounds.MaximumOSVersion} {
		if raw, present := fields[key]; present {
			value, ok := decodeJSONString(raw)
			if !ok || value == "" {
				return posture.OSVersionBounds{}, false
			}
			*version = value
		}
	}
	return bounds, true
}

func decodeGraceDays(fields map[string]json.RawMessage) (int, bool) {
	var days int
	raw, present := fields["graceDays"]
	if present && (json.Unmarshal(raw, &days) != nil || days < 0) {
		return 0, false
	}
	return days, true
}

func decodePositiveInt(raw json.RawMessage) (int, bool) {
	var value int
	return value, json.Unmarshal(raw, &value) == nil && value > 0
}

func (r postureRoutes) listCheckPolicies(w http.ResponseWriter, request *http.Request) {
	if !r.validGET(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	list, err := r.config.Service.ListCheckPolicies(request.Context(), session)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int `json:"schemaVersion"`
		posture.CheckPolicyList
	}{1, list})
}

func (r postureRoutes) readCheckPolicy(w http.ResponseWriter, request *http.Request) {
	policy := chi.URLParam(request, "policyId")
	if !r.validGET(request) || !canonicalid.Valid(policy) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	detail, err := r.config.Service.CheckPolicy(request.Context(), session, policy)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int                       `json:"schemaVersion"`
		Policy        posture.CheckPolicyDetail `json:"policy"`
	}{1, detail})
}

func (r postureRoutes) writeCheckPolicy(w http.ResponseWriter, policy posture.CheckPolicy) {
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                 `json:"schemaVersion"`
		Policy        posture.CheckPolicy `json:"policy"`
	}{1, policy})
}

func (r postureRoutes) createCheckPolicy(w http.ResponseWriter, request *http.Request) {
	if !r.validMutation(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureCheckPolicyCreateSchema)
	if !ok {
		return
	}
	name, nameOK := decodeJSONString(fields["name"])
	platform, platformOK := decodeJSONString(fields["platform"])
	rules, rulesOK := decodeStringArray(fields["ruleIds"])
	groups, groupsOK := decodeStringArray(fields["groupIds"])
	bounds, boundsOK := decodeOSVersionBounds(fields)
	grace, graceOK := decodeGraceDays(fields)
	custom, customOK := decodeInventoryCheck(fields)
	bundleIDs, bundleIDsOK := decodeRestrictedBundleIDs(fields)
	remediation, remediationOK := decodeRemediationScript(fields)
	if !nameOK || !platformOK || !rulesOK || !groupsOK || !boundsOK || !graceOK || !customOK || !bundleIDsOK || !remediationOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	policy, err := r.config.Service.CreateCheckPolicy(request.Context(), session, posture.CheckPolicyRequest{Name: name, Platform: platform, RuleIDs: rules, GroupIDs: groups, OSVersionBounds: bounds, GraceDays: grace, NotifyUserDuringGrace: string(fields["notifyUserDuringGrace"]) == "true", CustomCheck: custom, RestrictedBundleIDs: bundleIDs, RemediationScript: remediation})
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeCheckPolicy(w, policy)
}

func (r postureRoutes) reviseCheckPolicy(w http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "policyId")
	if !r.validMutation(request) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureCheckPolicyReviseSchema)
	if !ok {
		return
	}
	expected, expectedOK := decodePositiveInt(fields["expectedRevision"])
	name, nameOK := decodeJSONString(fields["name"])
	rules, rulesOK := decodeStringArray(fields["ruleIds"])
	groups, groupsOK := decodeStringArray(fields["groupIds"])
	bounds, boundsOK := decodeOSVersionBounds(fields)
	grace, graceOK := decodeGraceDays(fields)
	custom, customOK := decodeInventoryCheck(fields)
	bundleIDs, bundleIDsOK := decodeRestrictedBundleIDs(fields)
	remediation, remediationOK := decodeRemediationScript(fields)
	if !expectedOK || !nameOK || !rulesOK || !groupsOK || !boundsOK || !graceOK || !customOK || !bundleIDsOK || !remediationOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	policy, err := r.config.Service.UpdateCheckPolicy(request.Context(), session, id, posture.CheckPolicyRequest{Name: name, RuleIDs: rules, GroupIDs: groups, ExpectedRevision: expected, OSVersionBounds: bounds, GraceDays: grace, NotifyUserDuringGrace: string(fields["notifyUserDuringGrace"]) == "true", CustomCheck: custom, RestrictedBundleIDs: bundleIDs, RemediationScript: remediation})
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeCheckPolicy(w, policy)
}

func (r postureRoutes) retireCheckPolicy(w http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "policyId")
	if !r.validMutation(request) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureCheckPolicyRetireSchema)
	if !ok {
		return
	}
	expected, expectedOK := decodePositiveInt(fields["expectedRevision"])
	if !expectedOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	policy, err := r.config.Service.RetireCheckPolicy(request.Context(), session, id, expected)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeCheckPolicy(w, policy)
}
