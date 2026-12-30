package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// MountDeviceGroupRuleRoutes is intentionally separate from static group
// routes so dynamic-definition work can be mounted independently. During the
// wiring transition it uses a distinct receiver and can coexist with legacy
// handlers until their registrations are removed by the integration owner.
func MountDeviceGroupRuleRoutes(router chi.Router, config DeviceGroupRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		!validDeviceGroupBound(config.IngressBytes) || !validDeviceGroupBound(config.ResponseBytes) {
		return errors.New("complete device-group rule route dependencies and limits are required")
	}
	routes := deviceGroupRuleRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/device-groups/rule/options", agentOperation{authz.DeviceGroupsRead, routes.options})
	router.Method(http.MethodGet, "/api/v1/device-groups/{groupId}/rule", agentOperation{authz.DeviceGroupsRead, routes.inspect})
	router.Method(http.MethodPost, "/api/v1/device-groups/{groupId}/rule", agentOperation{authz.DeviceGroupsManage, routes.set})
	router.Method(http.MethodPost, "/api/v1/device-groups/{groupId}/rule/evaluate", agentOperation{authz.DeviceGroupsManage, routes.evaluate})
	router.Method(http.MethodPost, "/api/v1/device-groups/rule/preview", agentOperation{authz.DeviceGroupsRead, routes.preview})
	return nil
}

func (routes deviceGroupRuleRoutes) options(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(interface {
		RuleOptions(context.Context, string, string, []groups.PredicateChoice) ([]groups.PredicateOption, error)
	})
	if !ok {
		routes.write(writer, http.StatusOK, map[string]any{"options": deviceGroupStaticRuleOptions()})
		return
	}
	options, err := service.RuleOptions(request.Context(), session.UserID, session.ID, posturePredicateRules())
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, map[string]any{"options": options})
}

// deviceGroupStaticRuleOptions is the vocabulary without published custom
// attributes, for a service that cannot read them.
func deviceGroupStaticRuleOptions() []groups.PredicateOption {
	return groups.WithPostureRules(groups.PredicateOptions(), posturePredicateRules())
}

// posturePredicateRules lists every posture rule once, for the posture rule
// result fact. The console words each rule ID.
func posturePredicateRules() []groups.PredicateChoice {
	seen := map[string]bool{}
	rules := []groups.PredicateChoice{}
	for _, policy := range posture.Policies() {
		for _, rule := range policy.Rules {
			if !seen[rule.ID] {
				seen[rule.ID] = true
				rules = append(rules, groups.PredicateChoice{Value: rule.ID, Label: rule.ID})
			}
		}
	}
	return rules
}

type deviceGroupRuleRoutes struct {
	config  DeviceGroupRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes deviceGroupRuleRoutes) inspect(writer http.ResponseWriter, request *http.Request) {
	if !canonicalid.Valid(chi.URLParam(request, "groupId")) || !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(interface {
		ReadRule(context.Context, string, string, string) (groups.Rule, error)
	})
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	rule, err := service.ReadRule(request.Context(), session.UserID, session.ID, chi.URLParam(request, "groupId"))
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, map[string]groups.Rule{"rule": rule})
}

func (routes deviceGroupRuleRoutes) set(writer http.ResponseWriter, request *http.Request) {
	if !canonicalid.Valid(chi.URLParam(request, "groupId")) || !routes.validPost(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	rule, ok := routes.ruleBody(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Service.(interface {
		SetRule(context.Context, groups.SetRuleInput) error
	})
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	if err := service.SetRule(request.Context(), groups.SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: chi.URLParam(request, "groupId"), Rule: rule}); err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, map[string]bool{"saved": true})
}

func (routes deviceGroupRuleRoutes) evaluate(writer http.ResponseWriter, request *http.Request) {
	if !canonicalid.Valid(chi.URLParam(request, "groupId")) || !routes.validPost(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(interface {
		Evaluate(context.Context, groups.EvaluateInput) (groups.Revision, bool, error)
	})
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	revision, changed, err := service.Evaluate(request.Context(), groups.EvaluateInput{UserID: session.UserID, SessionID: session.ID, GroupID: chi.URLParam(request, "groupId"), TriggerKind: "on-demand"})
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, map[string]any{"revision": revision, "changed": changed})
}

func (routes deviceGroupRuleRoutes) preview(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPost(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	rule, ok := routes.ruleBody(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Service.(interface {
		Preview(context.Context, groups.PreviewInput) (groups.PreviewResult, error)
	})
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	result, err := service.Preview(request.Context(), groups.PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: rule})
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, map[string]groups.PreviewResult{"preview": result})
}

func (routes deviceGroupRuleRoutes) ruleBody(request *http.Request) (groups.Rule, bool) {
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1)) // #nosec G115 -- configured ingress bounds are far below MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		return groups.Rule{}, false
	}
	var rule groups.Rule
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&rule) != nil {
		return groups.Rule{}, false
	}
	var trailing any
	return rule, decoder.Decode(&trailing) == io.EOF
}

func (routes deviceGroupRuleRoutes) validPost(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding")
}
func (routes deviceGroupRuleRoutes) validRead(request *http.Request) bool {
	return len(request.URL.Query()) == 0 && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}
func (routes deviceGroupRuleRoutes) write(writer http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(encoded, '\n'))
}
