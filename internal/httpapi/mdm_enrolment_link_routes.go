package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

const mdmEnrolmentLinksPath = "/api/v1/mdm/enrolment-links"
const redeemMDMEnrolmentLinkPath = "/api/v1/user-enrolment/link-profile"

// MDMEnrolmentLinkService manages links and issues a fresh profile at redemption.
type MDMEnrolmentLinkService interface {
	CreateLink(context.Context, auth.Session, string, enrolmentlife.LinkSpec) (enrolmentlife.Link, string, error)
	ListLinks(context.Context, auth.Session, uuid.UUID) (enrolmentlife.LinkPage, error)
	RevokeLink(context.Context, auth.Session, uuid.UUID) error
	RedeemLink(context.Context, string, enrolmentlife.LinkRecipient) ([]byte, error)
}

type enrolmentLinkRecipients interface {
	LinkRecipientTx(context.Context, pgx.Tx, string) (uuid.UUID, error)
}

type mdmEnrolmentLinkRoutes struct {
	browser    ownerEnrollmentRoutes
	service    MDMEnrolmentLinkService
	recipients enrolmentLinkRecipients
	limits     enrolmentlife.LinkLimits
}

func mountMDMEnrolmentLinkRoutes(router chi.Router, lifecycle MDMEnrolmentLifecycleRoutesConfig, portal *UserEnrolmentRoutesConfig) {
	routes := mdmEnrolmentLinkRoutes{
		browser: ownerEnrollmentRoutes{sessions: lifecycle.Sessions, expectedOrigin: lifecycle.ExpectedOrigin},
		service: lifecycle.Links,
		limits:  enrolmentlife.EnrolmentLinkLimits(),
	}
	if portal != nil {
		routes.recipients, _ = portal.Service.(enrolmentLinkRecipients)
	}
	const capability = authz.MDMEnrolmentLinksManage
	router.Method(http.MethodGet, mdmEnrolmentLinksPath, agentOperation{capability, routes.list})
	router.Method(http.MethodPost, mdmEnrolmentLinksPath, agentOperation{capability, routes.create})
	router.Method(http.MethodPost, mdmEnrolmentLinksPath+"/{linkId}/revoke", agentOperation{capability, routes.revoke})
	router.Post(redeemMDMEnrolmentLinkPath, routes.redeem)
}

var mdmEnrolmentLinkSchema = strictObject{
	fields:   map[string]strictRule{"platform": {kind: strictString}, "expiresAt": {kind: strictString}, "maxUses": {kind: strictNumber}, "requireSignIn": {kind: strictBoolean}},
	required: required("platform", "expiresAt"),
}

func (routes mdmEnrolmentLinkRoutes) list(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(request.URL.RawQuery)
	after := uuid.Nil
	if values := query["after"]; len(values) == 1 && canonicalid.Valid(values[0]) {
		after = uuid.MustParse(values[0])
		delete(query, "after")
	}
	transport := *request
	requestURL := *request.URL
	requestURL.RawQuery = ""
	transport.URL = &requestURL
	if err != nil || len(query) != 0 || !validOwnerOrAgentGET(&transport, routes.browser.expectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	actor, ok := routes.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	page, err := routes.service.ListLinks(request.Context(), actor, after)
	if err != nil {
		writeMDMEnrolmentLinkFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, page)
}

func (routes mdmEnrolmentLinkRoutes) mutation(w http.ResponseWriter, request *http.Request, schema strictObject) (auth.Session, []byte, string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !routes.browser.validSchemaRequest(request) || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || headerPresent(request, "Content-Encoding") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, "", false
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || len(key) < routes.limits.IdempotencyKeyMinBytes || len(key) > routes.limits.IdempotencyKeyMaxBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, request.Body, routes.limits.RequestBytes))
	if _, schemaErr := decodeStrictObject(body, schema); err != nil || schemaErr != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, "", false
	}
	actor, ok := routes.browser.authorizeRequest(w, request)
	return actor, body, key, ok
}

func (routes mdmEnrolmentLinkRoutes) create(w http.ResponseWriter, request *http.Request) {
	actor, body, key, ok := routes.mutation(w, request, mdmEnrolmentLinkSchema)
	if !ok {
		return
	}
	var spec enrolmentlife.LinkSpec
	if json.Unmarshal(body, &spec) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if spec.RequireSignIn && routes.recipients == nil {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	link, token, err := routes.service.CreateLink(request.Context(), actor, key, spec)
	if err != nil {
		writeMDMEnrolmentLinkFailure(w, err)
		return
	}
	var result struct {
		Link     enrolmentlife.Link `json:"link"`
		ShareURL *string            `json:"shareUrl"`
	}
	result.Link = link
	status := http.StatusOK
	if token != "" {
		// The bearer never enters a request URL, referrer or redirect.
		share := routes.browser.expectedOrigin + oidc.EnrolmentPagePath + "#link=" + token
		result.ShareURL = &share
		status = http.StatusCreated
	}
	writeNoStoreJSON(w, status, result)
}

func (routes mdmEnrolmentLinkRoutes) revoke(w http.ResponseWriter, request *http.Request) {
	id := chi.URLParam(request, "linkId")
	if !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	actor, _, _, ok := routes.mutation(w, request, emptyObject)
	if !ok {
		return
	}
	if err := routes.service.RevokeLink(request.Context(), actor, uuid.MustParse(id)); err != nil {
		writeMDMEnrolmentLinkFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (routes mdmEnrolmentLinkRoutes) redeem(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// A native POST from a no-referrer document can send Origin: null.
	// Fetch Metadata must still prove it was a same-origin navigation.
	ownOrigin := exactSingletonHeader(request, "Origin", routes.browser.expectedOrigin) || exactSingletonHeader(request, "Origin", "null")
	if request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || headerPresent(request, "Authorization") || headerPresent(request, "Content-Encoding") ||
		!exactSingletonHeader(request, "Content-Type", "application/x-www-form-urlencoded") || !ownOrigin ||
		!exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") || !exactSingletonHeader(request, "Sec-Fetch-Mode", "navigate") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, request.Body, routes.limits.RequestBytes))
	defer clear(body)
	values, parseErr := url.ParseQuery(string(body))
	if err != nil || parseErr != nil || len(values) != 1 || len(values["token"]) != 1 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var recipient enrolmentlife.LinkRecipient
	if token := userEnrolmentToken(request); token != "" && routes.recipients != nil {
		recipient = func(ctx context.Context, tx pgx.Tx) (uuid.UUID, error) {
			user, err := routes.recipients.LinkRecipientTx(ctx, tx, token)
			if errors.Is(err, userenrol.ErrSignedOut) {
				return uuid.Nil, enrolmentlife.ErrLinkSignIn
			}
			return user, err
		}
	}
	profile, err := routes.service.RedeemLink(request.Context(), values.Get("token"), recipient)
	defer clear(profile)
	if err != nil {
		outcome := "unavailable"
		switch {
		case errors.Is(err, enrolmentlife.ErrLinkSignIn):
			outcome = "sign-in"
		case errors.Is(err, enrolmentlife.ErrLinkClosed):
			outcome = "closed"
		case errors.Is(err, userenrol.ErrRefused):
			outcome = "refused"
		}
		w.Header().Set("Location", oidc.EnrolmentPagePath+"?invitation="+outcome)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	userEnrolmentAttachment(w, "application/x-apple-aspen-config", "BrewMDM-Enrolment.mobileconfig", int64(len(profile)))
	_, _ = w.Write(profile)
}

func writeMDMEnrolmentLinkFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enrolmentlife.ErrLinkInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, enrolmentlife.ErrLinkClosed):
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not-found"})
	default:
		writeMDMEnrolmentLifecycleFailure(w, err)
	}
}
