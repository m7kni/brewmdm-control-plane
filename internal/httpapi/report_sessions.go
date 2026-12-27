package httpapi

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReportBrowserSessions adapts the shared paired browser-session proof to the
// report package without creating a second authentication mechanism.
type ReportBrowserSessions struct {
	store OwnerEnrollmentSessions
	pool  *pgxpool.Pool
}

func NewReportBrowserSessions(store OwnerEnrollmentSessions, pool *pgxpool.Pool) (*ReportBrowserSessions, error) {
	if store == nil || pool == nil {
		return nil, auth.ErrSessionUnavailable
	}
	return &ReportBrowserSessions{store: store, pool: pool}, nil
}

func (sessions *ReportBrowserSessions) AuthorizeReportRequest(request *http.Request, capability authz.Capability) (auth.Session, error) {
	if sessions == nil || sessions.store == nil || sessions.pool == nil || request == nil || !authz.ValidCapability(capability) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		return sessions.AuthorizeAgentRead(request, actor, capability)
	}
	sessionToken, csrfToken, ok := ownerEnrollmentCredentials(request)
	if !ok {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	session, err := sessions.store.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
	if err != nil {
		return auth.Session{}, err
	}
	if session.Scope != auth.GeneralSession || !canonicalid.Valid(session.ID) || !canonicalid.Valid(session.UserID) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	if err := sessions.authorizeCapability(request.Context(), session, capability); err != nil {
		return auth.Session{}, err
	}
	return session, nil
}

func (sessions *ReportBrowserSessions) PairedGeneralSession(request *http.Request) (auth.Session, error) {
	if sessions == nil || sessions.store == nil || request == nil {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	sessionToken, csrfToken, ok := ownerEnrollmentCredentials(request)
	if !ok {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	session, err := sessions.store.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
	if err != nil {
		return auth.Session{}, err
	}
	if session.Scope != auth.GeneralSession || !canonicalid.Valid(session.ID) || !canonicalid.Valid(session.UserID) {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	return session, nil
}

func (sessions *ReportBrowserSessions) authorizeCapability(ctx context.Context, session auth.Session, capability authz.Capability) error {
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		return auth.ErrSessionUnavailable
	}
	return store.WithTx(ctx, sessions.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockNone)
		if err != nil {
			return err
		}
		op := auth.OperationFor("report.session."+string(capability), capability)
		if devicescope.Narrowed(ctx) {
			_, err := auth.QualifyForList(ctx, tx, auth.Actor{Principal: principal}, op)
			return err
		}
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, op)
		if err != nil {
			return err
		}
		if decision.Result != auth.Permit {
			return auth.ErrSessionUnavailable
		}
		return nil
	})
}

// AuthorizeAgentRead checks a route capability and any narrower model-specific
// capabilities against the issuing Owner in the same read snapshot.
func (sessions *ReportBrowserSessions) AuthorizeAgentRead(request *http.Request, actor auth.Session, capability authz.Capability, extra ...authz.Capability) (auth.Session, error) {
	err := store.WithTx(request.Context(), sessions.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		return auth.RequireAgentGrant(request.Context(), tx, actor, capability, false, extra...)
	})
	return actor, err
}
