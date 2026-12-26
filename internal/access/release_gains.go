package access

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrNewerAccessRelease means the database has already enabled access rules
// that this server cannot enforce.
var ErrNewerAccessRelease = errors.New("access upgrade requires a newer server")

// ApplyReleaseGains fences startup after migration and before any operational
// writer. The marker, not the retention-managed audit event, decides whether
// the transition has already run.
func ApplyReleaseGains(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil || ctx == nil {
		return ErrUnavailable
	}
	return store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.access.release-gains',0))`); err != nil {
			return err
		}
		// Use a new statement snapshot after any competing upgrader commits.
		var latest string
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(release COLLATE "C"),'') FROM access_release_gains`).Scan(&latest); err != nil {
			return err
		}
		switch latest {
		case "":
			return applyMultipleRoles(ctx, tx)
		case "09":
			return nil
		default:
			return ErrNewerAccessRelease
		}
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
	// In the Admin projection, assignments identify the existing grants
	// that will expand, not new roles. Never disclose token identifiers.
	AddedCapabilities    []authz.Capability `json:"addedCapabilities,omitempty"`
	AgentCredentialCount *int               `json:"agentCredentialCount,omitempty"`
}

// ReleaseGains reads recorded and projected gains from the same snapshot as
// the live Owner check. It never creates assignments or records a transition.
func (service *Service) ReleaseGains(ctx context.Context, session auth.Session) (ReleaseGainsView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	if _, delegated := auth.AdmittedAgent(ctx); !ok || delegated && !agent {
		return ReleaseGainsView{}, ErrForbidden
	}
	actual, projected := ReleaseGain{Release: "09"}, ReleaseGain{Release: "10"}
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
		var applied time.Time
		if err := tx.QueryRow(ctx, `SELECT gains, applied_at FROM access_release_gains WHERE release=$1`, actual.Release).Scan(&actual.Gains, &applied); err != nil {
			return err
		}
		recorded := applied.UTC()
		actual.RecordedAt = &recorded
		projected.Gains, err = projectAdminAccess(ctx, tx)
		return err
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ReleaseGainsView{}, ErrForbidden
	}
	if err != nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	return ReleaseGainsView{Releases: []ReleaseGain{actual, projected}}, nil
}

func applyMultipleRoles(ctx context.Context, tx pgx.Tx) error {
	// Release B stores at most one directory winner per person. Compare
	// role identities, not row IDs, with the grants actually persisted.
	rows, err := tx.Query(ctx, `SELECT user_id,coalesce(custom_role_id::text,role) FROM access_assignments WHERE role_source='scim'`)
	if err != nil {
		return err
	}
	winners := make(map[uuid.UUID]string)
	var user uuid.UUID
	var role string
	if _, err := pgx.ForEachRow(rows, []any{&user, &role}, func() error {
		winners[user] = role
		return nil
	}); err != nil {
		return err
	}
	if err := scim.ReconcileAllAssignments(ctx, tx); err != nil {
		return err
	}
	gains, err := directoryAdditions(ctx, tx, winners)
	if err != nil {
		return err
	}
	facts := make([]audit.AccessReleaseGain, len(gains))
	for i, gain := range gains {
		facts[i].UserID = uuid.MustParse(gain.UserID)
		for _, assignment := range gain.Assignments {
			facts[i].AddedRoles = append(facts[i].AddedRoles, cmp.Or(assignment.CustomRoleID, string(assignment.Role)))
		}
	}
	at, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entry, err := audit.NewAccessReleaseGains("09", facts, at)
	if err != nil {
		return err
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO access_release_gains(release,gains,applied_at) VALUES ('09',$1,$2)`, gains, at)
	return err
}

func directoryAdditions(ctx context.Context, tx pgx.Tx, winners map[uuid.UUID]string) ([]UserGain, error) {
	rows, err := tx.Query(ctx, `SELECT a.user_id,a.id::text,a.role,coalesce(a.custom_role_id::text,''),a.limited,
		ARRAY(SELECT group_id::text FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)
		FROM access_assignments a WHERE a.role_source='scim'
		ORDER BY a.user_id,a.role COLLATE "C",a.custom_role_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	gains := []UserGain{}
	for rows.Next() {
		var user uuid.UUID
		var a Assignment
		var limited bool
		var groups []string
		if err := rows.Scan(&user, &a.ID, &a.Role, &a.CustomRoleID, &limited, &groups); err != nil {
			return nil, err
		}
		if a.CustomRoleID != "" {
			a.Role = ""
		}
		if winners[user] == cmp.Or(a.CustomRoleID, string(a.Role)) {
			continue
		}
		source := "scim"
		a.Source = &source
		a.Scope.Kind = "fleet"
		if limited {
			a.Scope = Scope{Kind: "groups", DeviceGroupIDs: append([]string{}, groups...)}
		}
		if len(gains) == 0 || gains[len(gains)-1].UserID != user.String() {
			gains = append(gains, UserGain{UserID: user.String()})
		}
		gain := &gains[len(gains)-1]
		gain.Assignments = append(gain.Assignments, a)
	}
	return gains, rows.Err()
}

func projectAdminAccess(ctx context.Context, tx pgx.Tx) ([]UserGain, error) {
	// Owners already have these rights. Only full, unexpired agent grants
	// follow the issuer's expansion. Fixed-scope tokens do not.
	rows, err := tx.Query(ctx, `SELECT a.user_id::text,a.id::text,a.role_source,a.role,
		(SELECT count(*) FROM api_tokens t JOIN api_token_scopes s ON s.token_id=t.id
		 WHERE t.created_by_user_id=a.user_id AND t.revoked_at IS NULL AND t.expires_at>now() AND s.scope=$3)
		FROM access_assignments a JOIN users u ON u.id=a.user_id
		WHERE u.state='active' AND u.removed_at IS NULL AND a.role=ANY($1::text[])
		AND NOT EXISTS (SELECT FROM access_assignments own WHERE own.user_id=a.user_id AND own.role=ANY($2::text[]))
		ORDER BY a.user_id`, authz.AdministrativePresets(), authz.StructuralOwnerPresets(), apitoken.AgentOperations)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	added := append(authz.OwnerReserved().Values(), authz.ApproveDeviceEnrollment)
	slices.Sort(added)
	gains := []UserGain{}
	for rows.Next() {
		var gain UserGain
		var a Assignment
		if err := rows.Scan(&gain.UserID, &a.ID, &a.Source, &a.Role, &gain.AgentCredentialCount); err != nil {
			return nil, err
		}
		a.Scope.Kind = "fleet"
		gain.Assignments = []Assignment{a}
		gain.AddedCapabilities = added
		gains = append(gains, gain)
	}
	return gains, rows.Err()
}
