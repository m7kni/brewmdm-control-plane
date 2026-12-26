package access

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrNewerAccessRelease means the database has already enabled access rules
// that this server cannot enforce.
var ErrNewerAccessRelease = errors.New("access upgrade requires a newer server")

// ApplyReleaseGains fences startup after migration and before any operational
// writer. Release 08 has no transition of its own and must not write a marker.
func ApplyReleaseGains(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil || ctx == nil {
		return ErrUnavailable
	}
	return store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.access.release-gains',0))`); err != nil {
			return err
		}
		// Use a new statement snapshot after any competing upgrader commits.
		var newer bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_release_gains WHERE release COLLATE "C" > '08')`).Scan(&newer); err != nil {
			return err
		}
		if newer {
			return ErrNewerAccessRelease
		}
		return nil
	})
}

// ReleaseGainsView contains the additions visible to an Owner.
type ReleaseGainsView struct {
	Releases []ReleaseGain `json:"releases"`
}

// ReleaseGain has a nil recorded time for a projection, not a committed upgrade.
type ReleaseGain struct {
	Release    string     `json:"release"`
	RecordedAt *time.Time `json:"recordedAt"`
	Gains      []UserGain `json:"gains"`
}

// UserGain identifies a person without disclosing directory claims.
type UserGain struct {
	UserID      string       `json:"userId"`
	Assignments []Assignment `json:"assignments"`
}

// ReleaseGains reads the next release's additions from the same snapshot as
// the live Owner check. It never creates assignments or records a transition.
func (service *Service) ReleaseGains(ctx context.Context, session auth.Session) (ReleaseGainsView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	if _, delegated := auth.AdmittedAgent(ctx); !ok || delegated && !agent {
		return ReleaseGainsView{}, ErrForbidden
	}
	var gains []UserGain
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		if agent {
			err = auth.RequireAgentOwnerGrant(ctx, tx, session, "", false)
		} else {
			now, clockErr := store.DatabaseNow(ctx, tx)
			if clockErr != nil {
				return clockErr
			}
			err = auth.RequireOIDCOwnerSessionRead(ctx, tx, actorID, sessionID, now)
		}
		if err != nil {
			return err
		}
		gains, err = projectMultipleRoles(ctx, tx)
		return err
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ReleaseGainsView{}, ErrForbidden
	}
	if err != nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	return ReleaseGainsView{Releases: []ReleaseGain{{Release: "09", Gains: gains}}}, nil
}

func projectMultipleRoles(ctx context.Context, tx pgx.Tx) ([]UserGain, error) {
	// Only preset mappings can exist in 08. Collapse equal matches first;
	// the stored winner is not an addition, even if several groups supply it.
	rows, err := tx.Query(ctx, `SELECT s.user_id, m.role, bool_and(m.limited),
		ARRAY_REMOVE(array_agg(DISTINCT g.group_id::text ORDER BY g.group_id::text), NULL)
		FROM scim_identities s
		JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active'
		JOIN users u ON u.id=s.user_id AND u.removed_at IS NULL
		JOIN scim_group_memberships gm ON gm.connection_id=s.connection_id AND gm.scim_identity_id=s.id
		JOIN scim_group_role_mappings m ON m.connection_id=gm.connection_id AND m.external_group_id=gm.external_group_id
		LEFT JOIN access_mapping_groups g ON g.connection_id=m.connection_id AND g.external_group_id=m.external_group_id
		WHERE m.custom_role_id IS NULL AND NOT EXISTS (
			SELECT FROM access_assignments a WHERE a.user_id=s.user_id AND (a.role=ANY($1::text[]) OR a.role=m.role))
		GROUP BY s.user_id,m.role ORDER BY s.user_id,m.role COLLATE "C"`, authz.StructuralOwnerPresets())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	gains := []UserGain{}
	for rows.Next() {
		var user uuid.UUID
		var role string
		var limited bool
		var groups []string
		if err := rows.Scan(&user, &role, &limited, &groups); err != nil {
			return nil, err
		}
		scope := Scope{Kind: "fleet"}
		if limited {
			scope = Scope{Kind: "groups", DeviceGroupIDs: append([]string{}, groups...)}
		}
		if len(gains) == 0 || gains[len(gains)-1].UserID != user.String() {
			gains = append(gains, UserGain{UserID: user.String()})
		}
		gain := &gains[len(gains)-1]
		// New assignments have no database ID yet. Give each person and
		// distinct role a stable preview ID independent of its current scope.
		id := uuid.NewHash(sha256.New(), user, []byte("brewmdm.access/09/scim/"+role), 8)
		source := "scim"
		gain.Assignments = append(gain.Assignments, Assignment{ID: id.String(), Source: &source, RoleChoice: RoleChoice{Role: authz.Role(role), Scope: scope}})
	}
	return gains, rows.Err()
}
