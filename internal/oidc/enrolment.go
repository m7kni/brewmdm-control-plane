package oidc

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Enrolment page sign-in (#1574). A person proves who they are to enrol their
// own Mac. The ceremony is the sign-in ceremony with its own state and browser
// correlation domains, so a sign-in or step-up callback can never consume an
// enrolment attempt and the reverse. It admits a person exactly as sign-in
// does, with or without a console role, and mints no console session: the
// recorder decides whether they may enrol and what they may do next.

// EnrolmentIdentity is the person an enrolment sign-in proved. Their account
// and identity are active and locked in the recording transaction.
type EnrolmentIdentity struct {
	UserID          uuid.UUID
	IdentityID      uuid.UUID
	AuthorityDigest [sha256.Size]byte
}

// EnrolmentSession is the enrolment page session a recorder opened. An empty
// Token means the person was refused; the recorder has audited why.
type EnrolmentSession struct {
	Token     string
	ExpiresAt time.Time
}

// EnrolmentSignIns owns what an enrolment sign-in may do.
type EnrolmentSignIns interface {
	// EnrolmentOpen reports whether the page accepts sign-ins now.
	EnrolmentOpen(ctx context.Context) (bool, error)
	// RecordSignInTx decides and records one sign-in in the identity transaction.
	RecordSignInTx(ctx context.Context, tx pgx.Tx, identity EnrolmentIdentity, now time.Time) (EnrolmentSession, error)
	// RefuseSignIn records that a verified identity could not be admitted.
	RefuseSignIn(ctx context.Context, connectionID uuid.UUID, identity Identity) error
	// RefuseUnattributedSignIn records one consumed attempt without a verified identity.
	RefuseUnattributedSignIn(ctx context.Context, reason EnrolmentUnattributedRefusal) error
}

// EnrolmentUnattributedRefusal contains no provider, request or identity data.
type EnrolmentUnattributedRefusal string

const (
	EnrolmentProviderCancelled  EnrolmentUnattributedRefusal = "provider-cancelled"
	EnrolmentVerificationFailed EnrolmentUnattributedRefusal = "verification-failed"
)

// CancelEnrolment consumes a correlated enrolment attempt without a token
// exchange. Unclaimed requests and replays cannot create an audit row.
func (service *Service) CancelEnrolment(ctx context.Context, state, browserCorrelation string, recorder EnrolmentSignIns) error {
	if recorder == nil || !service.validInitiationDependencies() || service.startupBinding == nil {
		return ErrUnavailable
	}
	limits := DefaultLimits()
	if _, err := parsePresentedSecret(state, limits.StateBytes); err != nil {
		return ErrUnavailable
	}
	if _, err := parsePresentedSecret(browserCorrelation, limits.StateBytes); err != nil {
		return ErrUnavailable
	}
	kind, err := service.enrolmentAttempt()
	if err != nil {
		return err
	}
	if _, err := service.claimAuthorization(ctx, uuid.Nil, kind.stateDigest(state), kind.correlationDigest(browserCorrelation)); err != nil {
		return ErrUnavailable
	}
	if err := recorder.RefuseUnattributedSignIn(ctx, EnrolmentProviderCancelled); err != nil {
		reportAuthenticationFailure(ctx, obs.RouteUserEnrolmentCallback, unavailable(obs.CauseAuditAppendFailed), obs.CauseUnclassifiedCompletionFailure)
		return ErrUnavailable
	}
	return nil
}

func enrolmentDigest(domain, presented string) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain + "\x00"))
	_, _ = digest.Write([]byte(presented))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func (service *Service) enrolmentAttempt() (attemptKind, error) {
	if service == nil || service.startupBinding == nil {
		return attemptKind{}, ErrUnavailable
	}
	// The console redirect's origin is validated at serving startup. Replace
	// only its path, not the persisted binding, and accept no request input.
	console, err := url.Parse(service.binding.RedirectURI)
	if err != nil || console.Scheme != "https" || console.Host == "" {
		return attemptKind{}, ErrUnavailable
	}
	redirect := (&url.URL{Scheme: console.Scheme, Host: console.Host, Path: EnrolmentCallbackPath}).String()
	return attemptKind{
		redirectURI: redirect,
		stateDigest: func(presented string) [sha256.Size]byte {
			return enrolmentDigest("brewmdm.oidc-enrolment-state/v2\x00"+redirect, presented)
		},
		correlationDigest: func(presented string) [sha256.Size]byte {
			return enrolmentDigest("brewmdm.oidc-enrolment-correlation/v2\x00"+redirect, presented)
		},
	}, nil
}

// BeginEnrolment starts an enrolment page sign-in.
func (service *Service) BeginEnrolment(ctx context.Context) (AuthorizationRequest, error) {
	kind, err := service.enrolmentAttempt()
	if err != nil {
		return AuthorizationRequest{}, err
	}
	request, err := service.beginAttempt(ctx, kind)
	if err == nil {
		return request, nil
	}
	reportAuthenticationFailure(ctx, obs.RouteOIDCStart, err, obs.CauseUnclassifiedInitiationFailure)
	if errors.Is(err, ErrAdmissionExhausted) {
		return AuthorizationRequest{}, ErrAdmissionExhausted
	}
	return AuthorizationRequest{}, ErrUnavailable
}

// confirmedLoginRefusal tags a policy decision made by the locked identity
// checks, not a failed read. Only portal completion uses it for presentation.
// The underlying authentication error still owns the private diagnostic.
type confirmedLoginRefusal struct{ error }

func (refusal confirmedLoginRefusal) Unwrap() error  { return refusal.error }
func (confirmedLoginRefusal) confirmedPortalDenial() {}

func isDirectConfirmedPortalDenial(err error) bool {
	_, ok := err.(interface{ confirmedPortalDenial() })
	return ok
}

// CompleteEnrolment finishes an enrolment page sign-in. Operational failures
// are indistinguishable. An audited policy refusal is a nil error with an
// empty session token.
func (service *Service) CompleteEnrolment(ctx context.Context, state, code, browserCorrelation string, recorder EnrolmentSignIns) (EnrolmentSession, error) {
	session, err := service.completeEnrolment(ctx, state, code, browserCorrelation, recorder)
	if err == nil {
		return session, nil
	}
	reportAuthenticationFailure(ctx, obs.RouteUserEnrolmentCallback, err, obs.CauseUnclassifiedCompletionFailure)
	// A rollback failure is joined with the cause by WithTx; it must not
	// present as a policy refusal. Match the decision directly.
	if isDirectConfirmedPortalDenial(err) {
		return EnrolmentSession{}, nil
	}
	return EnrolmentSession{}, ErrUnavailable
}

func (service *Service) completeEnrolment(ctx context.Context, state, code, browserCorrelation string, recorder EnrolmentSignIns) (EnrolmentSession, error) {
	kind, err := service.enrolmentAttempt()
	if recorder == nil || err != nil {
		return EnrolmentSession{}, unavailable(obs.CauseCompletionDependenciesIncomplete)
	}
	claimed, verified, err := service.exchangeAttempt(ctx, kind, state, code, browserCorrelation)
	if err != nil {
		// exchangeAttempt only returns a claim after consumption commits.
		// Never log raw inputs or failures from the provider in this fact.
		if claimed.attemptID != uuid.Nil {
			if auditErr := recorder.RefuseUnattributedSignIn(ctx, EnrolmentVerificationFailed); auditErr != nil {
				return EnrolmentSession{}, unavailable(obs.CauseAuditAppendFailed)
			}
		}
		return EnrolmentSession{}, err
	}
	var session EnrolmentSession
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		identity, identityErr := lockOIDCIdentityForLogin(ctx, tx, claimed.connectionID, claimed.connection, verified.identity, nil, true)
		refused := isDirectConfirmedPortalDenial(identityErr)
		if identityErr != nil && !refused {
			return identityErr
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, claimed.connectionID); err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailable(obs.CauseDatabaseClockUnreadable)
		}
		if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return unavailable(obs.CauseIDTokenExpiredAtMint)
		}
		if refused {
			// Keep the existing rollback and out-of-transaction refusal audit.
			return identityErr
		}
		proof := enrolmentAuthorityDigest(service.startupBinding, claimed.connection, identity.userID, identity.identityID, verified.identity.Subject)
		session, err = recorder.RecordSignInTx(ctx, tx, EnrolmentIdentity{UserID: identity.userID, IdentityID: identity.identityID, AuthorityDigest: proof}, now)
		if err != nil {
			return unavailable(obs.CauseSessionMintFailed)
		}
		return nil
	})
	if err != nil {
		// The identity was verified and could not be admitted: the attempt is
		// audited outside the transaction that rolled back.
		if refuseErr := recorder.RefuseSignIn(ctx, claimed.connectionID, verified.identity); refuseErr != nil {
			return EnrolmentSession{}, unavailable(obs.CauseAuditAppendFailed)
		}
		return EnrolmentSession{}, err
	}
	return session, nil
}
