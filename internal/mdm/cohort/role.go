package cohort

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid     = errors.New("invalid cohort request")
	ErrForbidden   = errors.New("cohort request forbidden")
	ErrConflict    = errors.New("cohort sources changed")
	ErrUnavailable = errors.New("cohort service unavailable")
	ErrBlocked     = errors.New("cohort publication has unknown or conflicting targets")
)

// AnnotateProfileRole creates one immutable Owner annotation of an issued
// profile. Replays must retain the same role; changing a device's role requires
// authenticating a profile from a different issuance lineage.
func AnnotateProfileRole(ctx context.Context, pool *pgxpool.Pool, session auth.Session, issuanceID uuid.UUID, role string) error {
	if pool == nil || issuanceID == uuid.Nil || (role != "laptop" && role != "server") {
		return ErrInvalid
	}
	actor, sid, err := writerIDs(session)
	if err != nil {
		return err
	}
	return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := requireOwnerOrAgent(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-profile-role/"+issuanceID.String()); err != nil {
			return err
		}
		// The annotation lock may have waited behind another Owner. Re-read the
		// database clock and fresh authority after that wait before replay or insert.
		now, err := requireOwnerOrAgent(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		var previous string
		err = tx.QueryRow(ctx, `SELECT role FROM mdm_cohort_profile_roles WHERE issuance_id=$1`, issuanceID).Scan(&previous)
		if err == nil {
			if previous != role {
				return ErrConflict
			}
			// A replay changes nothing; an agent's use still names the annotation.
			return auth.RecordAgentResource(ctx, tx, issuanceID.String())
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_profile_roles(issuance_id,role,actor_user_id,session_id,agent_use_id,annotated_at)VALUES($1,$2,$3,$4,$5,$6)`, issuanceID, role, actor, sessionColumn(sid), agentUseColumn(session), now)
		if err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, issuanceID.String())
	})
}

func sessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	actor, a := canonicalid.Read(session.UserID)
	sid, b := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || a != nil || b != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, sid, nil
}

// writerIDs is sessionIDs for a browser session. A delegated grant has no
// session: the issuing Owner is the actor and the grant is rechecked in the
// write transaction by requireOwnerOrAgent or requirePublisherOrAgent.
func writerIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.AgentGrant == nil {
		return sessionIDs(session)
	}
	actor, err := canonicalid.Read(session.UserID)
	if err != nil || session.ID != "" || session.Scope != "" {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, uuid.Nil, nil
}

// sessionColumn and agentUseColumn fill the exactly-one-of pair of columns.
func sessionColumn(sid uuid.UUID) any {
	if sid == uuid.Nil {
		return nil
	}
	return sid
}
func agentUseColumn(session auth.Session) any {
	if session.AgentGrant == nil {
		return nil
	}
	return session.AgentGrant.UseID
}

// requireAgentWriter rechecks the exact admitted use and its live issuer in
// the write transaction, holding their locks through commit. It is the bar of a
// preview or a publication, which a browser session needs only
// operations.create for; requireOwnerOrAgent adds the administrative role check.
func requireAgentWriter(ctx context.Context, tx pgx.Tx, session auth.Session) (time.Time, error) {
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, ErrForbidden
		}
		return time.Time{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now, nil
}

// requireOwnerOrAgent admits the writes a browser session needs administrative access
// for. A delegated write meets the same bar: the grant's issuer must be an Owner or Admin
// now, whoever may issue a grant.
func requireOwnerOrAgent(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID) (time.Time, error) {
	if session.AgentGrant == nil {
		return requireOwner(ctx, tx, actor, sid)
	}
	now, err := requireAgentWriter(ctx, tx, session)
	if err != nil {
		return time.Time{}, err
	}
	if err = requireOwnerRole(ctx, tx, actor); err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// requireOwnerRole refuses an actor without a current fleet-wide Owner or Admin assignment. The caller
// holds the actor's user row.
func requireOwnerRole(ctx context.Context, tx pgx.Tx, actor uuid.UUID) error {
	var owner bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_assignments a WHERE a.user_id=u.id AND a.role IN ($2,$3) AND NOT a.limited) FROM users u
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL`, actor, authz.Owner, authz.Admin).Scan(&owner); err != nil || !owner {
		return ErrForbidden
	}
	return nil
}

func requirePublisherOrAgent(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID) (time.Time, error) {
	if session.AgentGrant != nil {
		return requireAgentWriter(ctx, tx, session)
	}
	return requirePublisher(ctx, tx, actor, sid)
}

func requireOwner(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate); err != nil {
		return time.Time{}, ErrForbidden
	}
	if err = requireOwnerRole(ctx, tx, actor); err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// ReadCurrentProfileRoleTx selects only the active device-channel lineage. The
// role of an old enrollment, retired profile or unrelated issued certificate
// cannot make the result current. More than one surviving issuance is unknown.
func ReadCurrentProfileRoleTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (ProfileRole, string, error) {
	lineage, generation, err := mdm.ReadCohortLineageTx(ctx, tx, enrolmentID)
	return profileRole(lineage), generation, err
}

func profileRole(lineage mdm.CohortLineage) ProfileRole {
	return ProfileRole{IssuanceID: lineage.IssuanceID, Role: lineage.Role, Current: lineage.Current, ValidUntil: lineage.ValidUntil, issuedRightsMask: lineage.IssuedRightsMask}
}

func requirePublisher(ctx context.Context, tx pgx.Tx, actor, sid uuid.UUID) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate); err != nil {
		return time.Time{}, ErrForbidden
	}
	return now, nil
}
