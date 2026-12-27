package oidc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AdmissionPolicy is the deployment's just-in-time admission setting (#1667).
// ProviderAssignmentRestricted records the administrator's confirmation that
// the provider limits who may use the application; BrewMDM cannot inspect it.
type AdmissionPolicy struct {
	JITEnabled                   bool
	ProviderAssignmentRestricted bool
	Revision                     int64
}

// AdmissionUpdate is the revision-preconditioned change of the policy.
type AdmissionUpdate struct {
	JITEnabled                   bool
	ExpectedRevision             int64
	ProviderAssignmentRestricted bool
}

// HTTPAdmission is the policy's persistence boundary for the admission routes.
type HTTPAdmission interface {
	Get(context.Context, auth.Session) (AdmissionPolicy, error)
	Set(context.Context, auth.Session, AdmissionUpdate) (AdmissionPolicy, error)
}

// PostgresAdmission reads and writes the singleton admission policy.
type PostgresAdmission struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

func NewPostgresAdmission(pool *pgxpool.Pool, appender audit.Appender) *PostgresAdmission {
	return &PostgresAdmission{pool: pool, appender: appender}
}

func (service *PostgresAdmission) valid() bool {
	return service != nil && service.pool != nil && service.appender != nil
}

// Get returns the policy to a session holding access.read.
func (service *PostgresAdmission) Get(ctx context.Context, session auth.Session) (AdmissionPolicy, error) {
	if !service.valid() {
		return AdmissionPolicy{}, ErrUnavailable
	}
	var policy AdmissionPolicy
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if session.AgentGrant != nil {
			if auth.RequireAgentGrant(ctx, tx, session, authz.AccessRead, false) != nil {
				return ErrHTTPForbidden
			}
		} else if err := authorizeSessionCapability(ctx, tx, session, authz.AccessRead); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT jit_enabled, provider_assignment_restricted, revision FROM oidc_admission_policy WHERE singleton`).Scan(&policy.JITEnabled, &policy.ProviderAssignmentRestricted, &policy.Revision)
	})
	if err != nil && !errors.Is(err, ErrHTTPForbidden) {
		return AdmissionPolicy{}, ErrUnavailable
	}
	return policy, err
}

// Set changes the policy for a freshly confirmed Owner or Admin. The policy row is
// locked under the one outer authority lock, before the actor's own rows, so a
// concurrent sign-in (which share-locks it) and a competing writer serialise.
// A stale revision is a conflict and writes nothing.
func (service *PostgresAdmission) Set(ctx context.Context, session auth.Session, update AdmissionUpdate) (AdmissionPolicy, error) {
	if !service.valid() {
		return AdmissionPolicy{}, ErrUnavailable
	}
	if update.ExpectedRevision < 1 || (update.JITEnabled && !update.ProviderAssignmentRestricted) {
		return AdmissionPolicy{}, ErrConfiguration
	}
	actorID, actorErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if actorErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession || session.AgentGrant != nil || session.ReadGrant != nil {
		return AdmissionPolicy{}, ErrHTTPForbidden
	}
	var next AdmissionPolicy
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		var current int64
		if err := tx.QueryRow(ctx, `SELECT revision FROM oidc_admission_policy WHERE singleton FOR UPDATE`).Scan(&current); err != nil {
			return ErrUnavailable
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		principal, err := auth.ResolveSessionPrincipal(ctx, tx, actorID, sessionID, now, auth.LockUpdate)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrHTTPForbidden
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
			Key: "oidc.admission.set",
			AnyOf: []auth.Requirement{{
				All:        []authz.Capability{authz.AccessMutate},
				Presets:    authz.AdministrativePresets(),
				PersonOnly: true,
			}},
		})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			return ErrHTTPForbidden
		}
		if err := auth.RequireFreshGeneralSession(ctx, tx, actorID, sessionID, now); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrHTTPForbidden
			}
			return ErrUnavailable
		}
		if current != update.ExpectedRevision {
			return ErrHTTPConflict
		}
		if err := tx.QueryRow(ctx, `
UPDATE oidc_admission_policy
SET jit_enabled = $1, provider_assignment_restricted = $2, revision = revision + 1,
    updated_by_user_id = $3, updated_by_session_id = $4, updated_at = clock_timestamp()
WHERE singleton AND revision = $5
RETURNING jit_enabled, provider_assignment_restricted, revision`,
			update.JITEnabled, update.ProviderAssignmentRestricted, actorID, sessionID, update.ExpectedRevision,
		).Scan(&next.JITEnabled, &next.ProviderAssignmentRestricted, &next.Revision); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewOIDCAdmissionChanged(actorID.String(), next.JITEnabled, next.Revision)
		if err != nil {
			return ErrUnavailable
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrHTTPForbidden) || errors.Is(err, ErrHTTPConflict) {
			return AdmissionPolicy{}, err
		}
		return AdmissionPolicy{}, ErrUnavailable
	}
	return next, nil
}

func admissionProjection(policy AdmissionPolicy) map[string]any {
	return map[string]any{"jitEnabled": policy.JITEnabled, "revision": policy.Revision}
}

func (routes httpRoutes) getAdmission(writer http.ResponseWriter, request *http.Request) {
	route := obs.RouteOIDCAdmission
	if !routes.validOwnerGET(request) {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerRequestHeadersRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorizeOwnerRequest(writer, request, route)
	if !ok {
		return
	}
	policy, err := routes.config.Admission.Get(request.Context(), session)
	if err != nil {
		reportHTTPAuthenticationFailure(request, route, obs.CauseConfigurationReadFailed)
		writeConfigurationError(writer, err)
		return
	}
	writeHTTPJSON(writer, http.StatusOK, admissionProjection(policy))
}

func (routes httpRoutes) putAdmission(writer http.ResponseWriter, request *http.Request) {
	route := obs.RouteOIDCAdmission
	if !routes.validOwnerMutation(request) {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerMutationHeadersRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorizeOwnerRequest(writer, request, route)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 1025))
	if err != nil || len(raw) > 1024 || !bytes.Equal(bytes.TrimSpace(raw), raw) || len(raw) == 0 {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerMutationBodyRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	var input struct {
		JITEnabled                   *bool  `json:"jitEnabled"`
		ExpectedRevision             *int64 `json:"expectedRevision"`
		ProviderAssignmentRestricted *bool  `json:"providerAssignmentRestricted"`
	}
	if !decodeStrictJSON(raw, &input) || input.JITEnabled == nil || input.ExpectedRevision == nil || input.ProviderAssignmentRestricted == nil ||
		*input.ExpectedRevision < 1 || (*input.JITEnabled && !*input.ProviderAssignmentRestricted) {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerMutationPayloadRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	policy, err := routes.config.Admission.Set(request.Context(), session, AdmissionUpdate{
		JITEnabled: *input.JITEnabled, ExpectedRevision: *input.ExpectedRevision, ProviderAssignmentRestricted: *input.ProviderAssignmentRestricted,
	})
	if err != nil {
		reportHTTPAuthenticationFailure(request, route, obs.CauseConfigurationMutationFailed)
		writeConfigurationError(writer, err)
		return
	}
	writeHTTPJSON(writer, http.StatusOK, admissionProjection(policy))
}
