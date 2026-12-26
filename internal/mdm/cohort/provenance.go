package cohort

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// readPublicationProvenance reads the identity that proved a browser
// publication's session. An agent publication records its admitted use instead.
func readPublicationProvenance(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID, now time.Time) (uuid.NullUUID, error) {
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, actor, sid, now, auth.LockNone)
	if err != nil {
		return uuid.NullUUID{}, ErrForbidden
	}
	identity, ok := principal.OIDCIdentity()
	if !ok {
		return uuid.NullUUID{}, ErrForbidden
	}
	return uuid.NullUUID{UUID: identity, Valid: true}, nil
}

// beginPublicationWriter locks authority before targets or the source fence.
func beginPublicationWriter(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID) (time.Time, error) {
	if session.AgentGrant == nil {
		// Sign-in takes the identity before the user. Take it in the same order
		// because the browser publication's foreign key names that identity.
		if err := auth.LockSessionOIDCIdentity(ctx, tx, actor, sid); err != nil {
			return time.Time{}, err
		}
	}
	return requirePublisherOrAgent(ctx, tx, session, actor, sid)
}

func insertPublication(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, id, previewID string, reason any, now time.Time) error {
	var identity uuid.NullUUID
	if session.AgentGrant == nil {
		var err error
		identity, err = readPublicationProvenance(ctx, tx, actor, sid, now)
		if err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,oidc_identity_id,agent_use_id,override_reason,published_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, id, previewID, actor, sessionColumn(sid), identity, agentUseColumn(session), reason, now)
	return err
}

// closeAgentPublicationWriter rechecks time and authority without taking new
// locks after the source fence. The issuing Owner and exact grant were locked above.
func closeAgentPublicationWriter(ctx context.Context, tx pgx.Tx, session auth.Session, expires time.Time, extra ...authz.Capability) error {
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, false, extra...); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1`, expires).Scan(&valid); err != nil || !valid {
		return ErrForbidden
	}
	return nil
}

// closeBrowserPublicationWriter rechecks routine browser authority without
// taking new row locks after the source fence or rechecking the proof's age.
func closeBrowserPublicationWriter(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID, expires time.Time) (auth.Principal, error) {
	var finished time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM sessions WHERE id=$1 AND user_id=$2`, sid, actor).Scan(&finished); err != nil {
		return auth.Principal{}, ErrForbidden
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, actor, sid, finished, auth.LockNone)
	if err != nil || !principal.HasCompleteCapability(authz.OperationsCreate) {
		return auth.Principal{}, ErrForbidden
	}
	if err := closingProvenance(ctx, tx, expires); err != nil {
		return auth.Principal{}, err
	}
	return principal, nil
}

// closingProvenance rechecks the preview's expiry after the source fence
// without taking new row locks. The caller has just resolved the principal,
// which proved the session's OIDC provenance.
func closingProvenance(ctx context.Context, tx pgx.Tx, expires time.Time) error {
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1`, expires).Scan(&valid); err != nil || !valid {
		return ErrForbidden
	}
	return nil
}
