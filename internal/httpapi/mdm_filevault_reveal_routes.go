package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

// MDMFileVaultRevealRoutesConfig is present only while FileVault escrow and
// its reveal service are composed.
type MDMFileVaultRevealRoutesConfig struct {
	Service        *filevault.RevealService
	ExpectedOrigin string
	// agentApproval is set only by the OIDC router with a scoped bearer authority.
	agentApproval bool
}

const (
	mdmFileVaultRevealPath         = "/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal"
	mdmFileVaultRevealApprovalPath = "/api/v1/mdm/enrolments/{enrolmentId}/filevault/reveal-approval"
)

// MountMDMFileVaultRevealRoutes registers the recovery key reveal. A reveal
// needs device-secrets.reveal (Owner and Admin presets) and the session's
// shared step-up window, and the response is never cached. Ingress runs before
// authentication, which runs before proof. These routes use their own
// lock-free paired-cookie admission for browsers. The OIDC reveal, but not the
// approval, accepts a scoped bearer with a one-use approval from its issuing
// Owner.
func MountMDMFileVaultRevealRoutes(router chi.Router, config MDMFileVaultRevealRoutesConfig) error {
	if router == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM FileVault reveal routes require the reveal service and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{expectedOrigin: config.ExpectedOrigin}
	revealRequest := func(writer http.ResponseWriter, request *http.Request, validTransport bool) (string, bool) {
		device := chi.URLParam(request, "deviceChannelId")
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !validTransport || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || headerPresent(request, "Authorization") || len(device) == 0 || len(device) > 255 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return "", false
		}
		return device, true
	}
	// admit refuses an admitted agent and parses the paired credentials. The
	// service runs the one lock-free admission read.
	admit := func(writer http.ResponseWriter, request *http.Request, received time.Time) (filevault.RevealCredentials, bool) {
		if _, agent := auth.AdmittedAgent(request.Context()); agent {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return filevault.RevealCredentials{}, false
		}
		sessionToken, csrfToken, ok := ownerEnrollmentCredentials(request)
		if !ok {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return filevault.RevealCredentials{}, false
		}
		return filevault.RevealCredentials{SessionToken: sessionToken, CSRFToken: csrfToken, Received: received}, true
	}
	reveal := func(writer http.ResponseWriter, request *http.Request) {
		received := time.Now()
		device, ok := revealRequest(writer, request, browser.validSchemaRequest(request))
		if !ok {
			return
		}
		if _, agent := auth.AdmittedAgent(request.Context()); agent {
			if !config.agentApproval {
				writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
				return
			}
			fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{"approvalId": {kind: strictString}}, required: required("approvalId")})
			if !ok {
				return
			}
			id, valid := fileVaultApprovalUUID(fields["approvalId"])
			if !valid {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			result, publication, err := config.Service.RevealApprovedAgent(request.Context(), received, device, id)
			writeFileVaultApprovalResult(writer, request, http.StatusOK, result, publication, err)
			return
		}
		fields, ok := browser.strictBody(writer, request, secretRevealBody())
		if !ok {
			return
		}
		reason, reasonOK := decodeJSONString(fields["reasonCode"])
		// An aged proof is refused step-up-required and confirmed in place.
		if !reasonOK || !filevault.ValidRevealReason(reason) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		credentials, ok := admit(writer, request, received)
		if !ok {
			return
		}
		result, publication, err := config.Service.RevealInWindow(request.Context(), credentials, device, reason)
		writeFileVaultApprovalResult(writer, request, http.StatusOK, result, publication, err)
	}
	if config.agentApproval {
		router.Method(http.MethodPost, mdmFileVaultRevealPath, deviceSecretsOperation(filevault.RevealCapability, reveal))
		router.Post(mdmFileVaultRevealApprovalPath, fileVaultApprovalHandler(config, browser, admit))
	} else {
		router.Post(mdmFileVaultRevealPath, reveal)
	}
	return nil
}

// fileVaultRevealTransport keeps browser framing on the approval, even if an
// agent principal is present. The approval's admission must refuse it.
func fileVaultRevealTransport(request *http.Request, origin string) bool {
	return exactSingletonHeader(request, "Content-Type", "application/json") &&
		exactSingletonHeader(request, "Origin", origin) &&
		exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") &&
		exactSingletonHeader(request, "Sec-Fetch-Mode", "cors")
}

// Domain errors carry no request or secret values. Every refusal after
// admission is one generic 403; a failed or unknown COMMIT is 503 and never
// retryable.
func writeFileVaultRevealFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, filevault.ErrRevealInvalid):
		writeFailure(writer, FailureSet{Schema: filevault.ErrRevealInvalid})
	case errors.Is(err, filevault.ErrRevealUnauthenticated):
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
	case errors.Is(err, filevault.ErrRevealForbidden):
		writeFailure(writer, FailureSet{Authorization: filevault.ErrRevealForbidden})
	default:
		writeNoStoreJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "unavailable", "cause": "A required service is unavailable.", "retryable": false})
	}
}
