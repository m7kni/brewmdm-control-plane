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

// AssignmentSet replaces the local roles only if the displayed version is current.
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
	if err != nil {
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

// Preset names and canonical custom role UUIDs are disjoint.
func (c RoleChoice) key() string {
	if c.CustomRoleID != "" {
		return c.CustomRoleID
	}
	return string(c.Role)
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

// SetAssignments replaces a non-empty set of distinct local roles and scopes atomically.
func (service *Service) SetAssignments(ctx context.Context, session auth.Session, userID string, request AssignmentSet) (AssignmentProjection, error) {
	version, err := hex.DecodeString(request.ExpectedVersion)
	if err != nil || len(version) != sha256.Size || hex.EncodeToString(version) != request.ExpectedVersion || len(request.Assignments) == 0 {
		return AssignmentProjection{}, ErrInvalidInput
	}
	seen := make(map[string]bool, len(request.Assignments))
	for _, choice := range request.Assignments {
		if choice.validate() != nil || seen[choice.key()] {
			return AssignmentProjection{}, ErrInvalidInput
		}
		seen[choice.key()] = true
	}
	return service.change(ctx, session, userID, replaceAssignments, request)
}

// Reserve existing IDs for retained roles before pairing replacements with
// vacated slots. Scope edits and request reordering never move role evidence.
func (service *Service) reconcileAssignments(ctx context.Context, tx pgx.Tx, actor, subject uuid.UUID, current []Assignment, choices []RoleChoice, now time.Time) error {
	wanted := make(map[string]RoleChoice, len(choices))
	for _, choice := range choices {
		wanted[choice.key()] = choice
	}
	var spare []Assignment
	var adopted bool
	for _, a := range current {
		// Only a retired namespace can reach this local writer. Even a
		// retained role needs new provenance when local control takes over.
		adopted = adopted || a.Source != nil && *a.Source == "scim"
		choice, ok := wanted[a.key()]
		if !ok {
			spare = append(spare, a)
			continue
		}
		delete(wanted, a.key())
		if err := service.replaceAssignment(ctx, tx, actor, subject, a, choice, now); err != nil {
			return err
		}
	}
	if !adopted && len(spare) == 0 && len(wanted) == 0 {
		return nil
	}
	for _, choice := range choices {
		if _, ok := wanted[choice.key()]; !ok {
			continue
		}
		previous := Assignment{RoleChoice: RoleChoice{Scope: Scope{Kind: "fleet"}}}
		if len(spare) > 0 {
			previous, spare = spare[0], spare[1:]
		}
		if err := service.replaceAssignment(ctx, tx, actor, subject, previous, choice, now); err != nil {
			return err
		}
	}
	for _, a := range spare {
		if _, err := tx.Exec(ctx, `DELETE FROM access_assignments WHERE id=$1`, a.ID); err != nil {
			return mapWriteError(err)
		}
	}
	entry, err := audit.NewUserRoleChanged(actor.String(), subject.String())
	if err != nil {
		return ErrInvalidInput
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return fmt.Errorf("%w: append role change: %w", ErrUnavailable, err)
	}
	return nil
}

func (service *Service) replaceAssignment(ctx context.Context, tx pgx.Tx, actor, subject uuid.UUID, current Assignment, choice RoleChoice, now time.Time) error {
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
	roleChanged := choice.key() != current.key() || current.Source != nil && *current.Source == "scim"
	if !scopeChanged && !roleChanged {
		return nil
	}
	var event uuid.NullUUID
	if roleChanged {
		var custom uuid.UUID
		if choice.CustomRoleID != "" {
			custom, err = canonicalUUID(choice.CustomRoleID)
			if err != nil {
				return err
			}
		}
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
	return nil
}
