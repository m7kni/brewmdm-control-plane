package versionlock

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	// ErrGroupLockChanged refuses a change made against a group lock revision
	// that is no longer current.
	ErrGroupLockChanged = fmt.Errorf("%w: the group lock has changed", ErrConflict)
	// ErrStaleSource refuses a manifest whose Brewfile has changed since the
	// manifest was generated.
	ErrStaleSource = fmt.Errorf("%w: the manifest's Brewfile has changed", ErrConflict)
)

// GroupLockChange is the group's lock after a set or withdrawal. Changed is
// false when the request asked for the lock the group already had.
type GroupLockChange struct {
	GroupID        string  `json:"groupId"`
	Revision       uint64  `json:"revision"`
	ManifestDigest *string `json:"manifestDigest"`
	Changed        bool    `json:"changed"`
}

// SetGroupLock locks a device group to an advisory manifest, or withdraws the
// group's lock when manifestDigest is nil. The lock follows the group's
// current committed membership. It is advisory desired state: it changes no
// signed effective policy, and drift compares member inventory against it.
//
// Asking for the lock the group already has, or withdrawing a lock the group
// does not have, changes nothing and succeeds whatever expectedRevision says.
// Any other change must name the group's current lock revision (0 for a group
// never locked) and refuses a manifest whose Brewfile has changed since it was
// generated. The actor needs policy.activate: a routine browser session, or an
// admitted agent grant rechecked in this transaction.
func (s *Service) SetGroupLock(ctx context.Context, session auth.Session, groupID string, manifestDigest *string, expectedRevision uint64) (GroupLockChange, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return GroupLockChange{}, ErrUnavailable
	}
	who, err := groupLockActor(session)
	if err != nil {
		return GroupLockChange{}, err
	}
	group, err := parseID(groupID)
	if err != nil || expectedRevision >= math.MaxInt64 {
		return GroupLockChange{}, ErrInvalidContract
	}
	var digest []byte
	if manifestDigest != nil {
		digest, err = hex.DecodeString(*manifestDigest)
		if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != *manifestDigest {
			return GroupLockChange{}, ErrInvalidContract
		}
	}
	var result GroupLockChange
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := who.authorize(ctx, tx, now); err != nil {
			return err
		}
		var groupRevision int64
		// Hold the group so it cannot be deleted under the new lock row.
		if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1 FOR SHARE`, group).Scan(&groupRevision); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		var current int64
		var currentDigest []byte
		if err := tx.QueryRow(ctx, `SELECT revision,manifest_digest FROM version_lock_group_locks WHERE group_id=$1 ORDER BY revision DESC LIMIT 1`, group).Scan(&current, &currentDigest); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		result = GroupLockChange{GroupID: group.String(), Revision: uint64(current), ManifestDigest: hexOrNil(currentDigest)} // #nosec G115 -- the column CHECK keeps revision positive.
		if bytes.Equal(digest, currentDigest) {
			return nil
		}
		if uint64(current) != expectedRevision { // #nosec G115 -- the column CHECK keeps revision positive.
			return ErrGroupLockChanged
		}
		if digest != nil {
			var stale bool
			err := tx.QueryRow(ctx, `SELECT brewfile.source_digest IS DISTINCT FROM manifest.source_digest
				FROM version_lock_manifests AS manifest JOIN brewfiles AS brewfile ON brewfile.id=manifest.brewfile_id
				WHERE manifest.manifest_digest=$1 FOR SHARE OF brewfile`, digest).Scan(&stale)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return ErrUnavailable
			}
			if stale {
				return ErrStaleSource
			}
		}
		lockID := uuid.New()
		next := current + 1
		if _, err := tx.Exec(ctx, `INSERT INTO version_lock_group_locks(id,group_id,revision,manifest_digest,group_revision,actor_user_id,actor_session_id,agent_use_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			lockID, group, next, digest, groupRevision, who.user, who.sessionRef(), session.AgentUseID(), now); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrGroupLockChanged
			}
			return ErrUnavailable
		}
		fact := audit.VersionLockGroupLock{Event: audit.VersionLockGroupLockSet, Actor: who.user, Session: who.session, AgentCredential: who.token,
			Group: group, Lock: lockID, Revision: next, GroupRevision: groupRevision, ManifestDigest: digest, PreviousManifestDigest: currentDigest, At: now}
		if digest == nil {
			fact.Event, fact.ManifestDigest, fact.PreviousManifestDigest = audit.VersionLockGroupLockWithdrawn, currentDigest, nil
		}
		entry, err := audit.NewVersionLockGroupLock(fact)
		if err != nil {
			return ErrUnavailable
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, lockID.String()); err != nil {
			return ErrUnavailable
		}
		result = GroupLockChange{GroupID: group.String(), Revision: uint64(next), ManifestDigest: hexOrNil(digest), Changed: true} // #nosec G115 -- next is positive.
		return nil
	})
	if err != nil {
		return GroupLockChange{}, err
	}
	return result, nil
}

func hexOrNil(value []byte) *string {
	if value == nil {
		return nil
	}
	encoded := hex.EncodeToString(value)
	return &encoded
}

type groupLockWho struct {
	user, session, token uuid.UUID
	agent                *auth.Session
}

func groupLockActor(session auth.Session) (groupLockWho, error) {
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return groupLockWho{}, ErrForbidden
	}
	if session.AgentGrant != nil {
		if session.ID != "" || session.Scope != "" || session.AgentGrant.TokenID == uuid.Nil || session.AgentGrant.UseID == uuid.Nil {
			return groupLockWho{}, ErrForbidden
		}
		return groupLockWho{user: user, token: session.AgentGrant.TokenID, agent: &session}, nil
	}
	sid, err := canonicalid.Read(session.ID)
	if session.Scope != authz.GeneralSession || err != nil {
		return groupLockWho{}, ErrForbidden
	}
	return groupLockWho{user: user, session: sid}, nil
}

// authorize checks the authority to change what a group locks to, the
// authority policy activation uses.
func (who groupLockWho) authorize(ctx context.Context, tx pgx.Tx, now time.Time) error {
	if who.agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *who.agent, authz.PolicyActivate, true); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		return nil
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, who.user, who.session, now, authz.PolicyActivate); errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	return nil
}

// sessionRef is the browser session ID for a column that is NULL for an agent.
func (who groupLockWho) sessionRef() any {
	if who.agent != nil {
		return nil
	}
	return who.session
}
