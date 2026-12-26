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
		var applied []string
		if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT release FROM access_release_gains ORDER BY release COLLATE "C")`).Scan(&applied); err != nil {
			return err
		}
		// Accept only complete prefixes. Never infer a missing 09 from a 10 marker.
		switch {
		case len(applied) == 0:
			if err := applyMultipleRoles(ctx, tx); err != nil {
				return err
			}
		case slices.Equal(applied, []string{"09"}):
			// Keep the assignments and gains committed by the preceding release.
		case slices.Equal(applied, []string{"09", "10"}):
			return nil
		default:
			return ErrNewerAccessRelease
		}
		return applyAdminAccess(ctx, tx)
	})
}

// ReleaseGainsView contains the additions visible to Owners and Admins.
type ReleaseGainsView struct {
	Releases []ReleaseGain `json:"releases"`
}

// ReleaseGain records one committed upgrade.
type ReleaseGain struct {
	Release    string     `json:"release"`
	RecordedAt *time.Time `json:"recordedAt"`
	Gains      []UserGain `json:"gains"`
}

// UserGain identifies a person without disclosing directory claims.
type UserGain struct {
	UserID      string       `json:"userId"`
	Assignments []Assignment `json:"assignments"`
	// For Admins, assignments identify the grants that expanded, not new roles.
	// Never disclose token identifiers.
	AddedCapabilities    []authz.Capability `json:"addedCapabilities,omitempty"`
	AgentCredentialCount *int               `json:"agentCredentialCount,omitempty"`
}

// ReleaseGains reads both recorded upgrades in the same snapshot as the
// live administrative check. Later changes to assignments never rewrite gains.
func (service *Service) ReleaseGains(ctx context.Context, session auth.Session) (ReleaseGainsView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	actorID, sessionID, agent, ok := validateSessionActor(session)
	if admitted, delegated := auth.AdmittedAgent(ctx); !ok || delegated && (!agent || admitted.UserID != session.UserID || *admitted.AgentGrant != *session.AgentGrant) {
		return ReleaseGainsView{}, ErrForbidden
	}
	releases := []ReleaseGain{{Release: "09"}, {Release: "10"}}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if agent {
			if err := auth.RequireAgentGrant(ctx, tx, session, "", false); err != nil {
				return err
			}
		} else {
			now, clockErr := store.DatabaseNow(ctx, tx)
			if clockErr != nil {
				return clockErr
			}
			principal, resolveErr := auth.ResolveSessionPrincipal(ctx, tx, actorID, sessionID, now, auth.LockNone)
			if resolveErr != nil {
				return resolveErr
			}
			decision, decideErr := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
				Key: "access.release-gains", AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}},
			})
			if decideErr != nil {
				return decideErr
			}
			if decision.Result != auth.Permit {
				return auth.ErrSessionUnavailable
			}
		}
		for i := range releases {
			var applied time.Time
			if err := tx.QueryRow(ctx, `SELECT gains, applied_at FROM access_release_gains WHERE release=$1`, releases[i].Release).Scan(&releases[i].Gains, &applied); err != nil {
				return err
			}
			recorded := applied.UTC()
			releases[i].RecordedAt = &recorded
		}
		return nil
	})
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ReleaseGainsView{}, ErrForbidden
	}
	if err != nil {
		return ReleaseGainsView{}, ErrUnavailable
	}
	return ReleaseGainsView{Releases: releases}, nil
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
	return recordRelease(ctx, tx, "09", gains, facts)
}

func recordRelease(ctx context.Context, tx pgx.Tx, release string, gains []UserGain, facts []audit.AccessReleaseGain) error {
	at, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	entry, err := audit.NewAccessReleaseGains(release, facts, at)
	if err != nil {
		return err
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO access_release_gains(release,gains,applied_at) VALUES ($1,$2,$3)`, release, gains, at)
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

func applyAdminAccess(ctx context.Context, tx pgx.Tx) error {
	gains, err := adminAdditions(ctx, tx)
	if err != nil {
		return err
	}
	facts := make([]audit.AccessReleaseGain, len(gains))
	for i, gain := range gains {
		facts[i].UserID = uuid.MustParse(gain.UserID)
		for _, capability := range gain.AddedCapabilities {
			facts[i].AddedCapabilities = append(facts[i].AddedCapabilities, string(capability))
		}
	}
	return recordRelease(ctx, tx, "10", gains, facts)
}

func adminAdditions(ctx context.Context, tx pgx.Tx) ([]UserGain, error) {
	// Owners already have these rights. Only full, unexpired agent grants
	// follow the issuer's expansion. Fixed-scope tokens do not.
	rows, err := tx.Query(ctx, `SELECT a.user_id::text,a.id::text,a.role_source,a.role,
		(SELECT count(*) FROM api_tokens t JOIN api_token_scopes s ON s.token_id=t.id
		 WHERE t.created_by_user_id=a.user_id AND t.revoked_at IS NULL AND t.expires_at>statement_timestamp() AND s.scope=$3)
		FROM access_assignments a JOIN users u ON u.id=a.user_id
		WHERE u.state='active' AND u.removed_at IS NULL AND a.role=ANY($1::text[])
		AND NOT EXISTS (SELECT FROM access_assignments own WHERE own.user_id=a.user_id AND own.role=ANY($2::text[]))
		ORDER BY a.user_id,a.id`, authz.AdministrativePresets(), authz.StructuralOwnerPresets(), apitoken.AgentOperations)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// Freeze the 09-to-10 difference, including the separate server enrolment
	// permission. Newer presets must not change a historical upgrade.
	added := []authz.Capability{
		authz.ApproveDeviceEnrollment, authz.AuditExport, authz.BrewfilesManage,
		authz.DeviceApprove, authz.DeviceRevoke, authz.EndpointSecretsManage,
		authz.IdentityManage, authz.ManageADECredential, authz.NotificationsManage,
		authz.PolicyActivate, authz.RemediationManage, authz.SBOMExport,
		authz.SBOMVerifierMetadata, authz.VettedCommandsManage,
	}
	gains := []UserGain{}
	for rows.Next() {
		var gain UserGain
		var a Assignment
		if err := rows.Scan(&gain.UserID, &a.ID, &a.Source, &a.Role, &gain.AgentCredentialCount); err != nil {
			return nil, err
		}
		a.Scope.Kind = "fleet"
		if len(gains) == 0 || gains[len(gains)-1].UserID != gain.UserID {
			gain.AddedCapabilities = added
			gains = append(gains, gain)
		}
		person := &gains[len(gains)-1]
		person.Assignments = append(person.Assignments, a)
	}
	return gains, rows.Err()
}
