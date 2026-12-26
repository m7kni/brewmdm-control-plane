package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Scope distinguishes fleet access from an explicit, possibly empty, set of groups.
type Scope struct {
	Kind           string   `json:"kind"`
	DeviceGroupIDs []string `json:"deviceGroupIds,omitzero"`
}

// RoleChoice contains exactly one preset or custom role, with its own scope.
type RoleChoice struct {
	Role         authz.Role `json:"role,omitempty"`
	CustomRoleID string     `json:"customRoleId,omitempty"`
	Scope        Scope      `json:"scope"`
}

// AssignmentSet replaces the local assignment only if the displayed version is current.
type AssignmentSet struct {
	Assignments     []RoleChoice `json:"assignments"`
	ExpectedVersion string       `json:"expectedVersion"`
}

// Assignment identifies the grant and its provenance. A missing historical source stays null.
type Assignment struct {
	ID     string  `json:"id"`
	Source *string `json:"source"`
	RoleChoice
}

// AssignmentProjection is shared by the People list and the replacement response.
type AssignmentProjection struct {
	Assignments []Assignment `json:"assignments"`
	Version     string       `json:"version"`
}

// ReadAssignments projects the current assignments inside the caller's authorised snapshot.
func ReadAssignments(ctx context.Context, tx pgx.Tx, userID string) (AssignmentProjection, error) {
	rows, err := tx.Query(ctx, `SELECT a.id::text,a.role_source,a.role,coalesce(a.custom_role_id::text,''),a.limited,
 ARRAY(SELECT group_id::text FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)
 FROM access_assignments a WHERE a.user_id=$1 ORDER BY a.role_source,a.id`, userID)
	if err != nil {
		return AssignmentProjection{}, ErrUnavailable
	}
	assignments, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Assignment, error) {
		var a Assignment
		var limited bool
		var groups []string
		if err := row.Scan(&a.ID, &a.Source, &a.Role, &a.CustomRoleID, &limited, &groups); err != nil {
			return Assignment{}, err
		}
		if a.Role == authz.Custom {
			a.Role = ""
		}
		a.Scope.Kind = "fleet"
		if limited {
			a.Scope = Scope{Kind: "groups", DeviceGroupIDs: append([]string{}, groups...)}
		}
		return a, nil
	})
	if err != nil || len(assignments) > 1 {
		return AssignmentProjection{}, ErrUnavailable
	}
	if assignments == nil {
		assignments = []Assignment{}
	}
	data, err := json.Marshal(assignments)
	if err != nil {
		return AssignmentProjection{}, ErrUnavailable
	}
	digest := sha256.Sum256(data)
	return AssignmentProjection{Assignments: assignments, Version: hex.EncodeToString(digest[:])}, nil
}

func (p AssignmentProjection) current() Assignment {
	if len(p.Assignments) == 0 {
		return Assignment{RoleChoice: RoleChoice{Scope: Scope{Kind: "fleet"}}}
	}
	return p.Assignments[0]
}

func (c RoleChoice) storedRole() authz.Role {
	if c.CustomRoleID != "" {
		return authz.Custom
	}
	return c.Role
}

func allowsGroupScope(role authz.Role) bool {
	return role != "" && !slices.Contains(authz.AdministrativePresets(), role)
}

func (c RoleChoice) validate() error {
	if c.CustomRoleID != "" {
		if _, err := canonicalUUID(c.CustomRoleID); err != nil || c.Role != "" {
			return ErrInvalidInput
		}
	} else if !authz.ValidRole(c.Role) {
		return ErrInvalidInput
	}
	_, err := c.Scope.groups()
	return err
}

// SetAssignments replaces one local role and its complete scope atomically.
func (service *Service) SetAssignments(ctx context.Context, session auth.Session, userID string, request AssignmentSet) (AssignmentProjection, error) {
	version, err := hex.DecodeString(request.ExpectedVersion)
	if err != nil || len(version) != sha256.Size || hex.EncodeToString(version) != request.ExpectedVersion || len(request.Assignments) != 1 {
		return AssignmentProjection{}, ErrInvalidInput
	}
	if err := request.Assignments[0].validate(); err != nil {
		return AssignmentProjection{}, err
	}
	return service.change(ctx, session, userID, replaceAssignments, request)
}

func (service *Service) replaceAssignment(ctx context.Context, tx pgx.Tx, actor, subject uuid.UUID, current Assignment, choice RoleChoice, custom uuid.UUID, now time.Time) error {
	groups, err := choice.Scope.groups()
	if err != nil {
		return err
	}
	if groups != nil && !allowsGroupScope(choice.storedRole()) {
		return ErrConflict
	}
	previous, err := current.Scope.groups()
	if err != nil {
		return ErrUnavailable
	}
	scopeChanged := (groups == nil) != (previous == nil) || !slices.Equal(groups, previous)
	roleChanged := choice.Role != current.Role || choice.CustomRoleID != current.CustomRoleID
	if !scopeChanged && !roleChanged {
		return nil
	}
	if !canChangeRoleWhileEmailPending(choice.Role) {
		pending, err := hasPendingEmail(ctx, tx, subject)
		if err != nil {
			return ErrUnavailable
		}
		if pending {
			return ErrConflict
		}
	}
	var event uuid.NullUUID
	if roleChanged {
		event, err = service.roleEditEvidence(ctx, tx, actor, subject, choice.storedRole(), custom)
		if err != nil {
			return err
		}
	}
	id := current.ID
	if id == "" {
		err = tx.QueryRow(ctx, `INSERT INTO access_assignments(user_id,role,custom_role_id,role_source,current_role_event_id,limited)
 VALUES($1,$2,NULLIF($3::text,'')::uuid,'local',$4,false) RETURNING id::text`, subject, choice.storedRole(), choice.CustomRoleID, event).Scan(&id)
	} else if roleChanged {
		// A promotion and its move to fleet access must obey the same row check.
		_, err = tx.Exec(ctx, `UPDATE access_assignments SET role=$2,custom_role_id=NULLIF($3::text,'')::uuid,
 role_source='local',current_role_event_id=$4,limited=limited AND $5 WHERE id=$1`, id, choice.storedRole(), choice.CustomRoleID, event, groups != nil)
	}
	if err != nil {
		return mapWriteError(err)
	}
	if scopeChanged {
		if err := service.writeScope(ctx, tx, id, actor, subject, groups, now); err != nil {
			return err
		}
	}
	if err := apitoken.RevokeDisallowedMintedTokensInTx(ctx, tx, actor, subject, now); err != nil {
		return ErrUnavailable
	}
	if roleChanged {
		entry, err := audit.NewUserRoleChanged(actor.String(), subject.String())
		if err != nil {
			return ErrInvalidInput
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return fmt.Errorf("%w: append role change: %w", ErrUnavailable, err)
		}
	}
	return nil
}
