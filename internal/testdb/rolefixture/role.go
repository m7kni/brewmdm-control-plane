// Package rolefixture provides a minimal database fixture helper for creating,
// updating, scoping and reading user role state across storage layouts. It
// imports only driver and UUID packages so testdb and auth tests can share it
// without dependency cycles.
package rolefixture

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Querier is the minimal transaction surface satisfied by pgx.Tx and *pgxpool.Pool.
type Querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// RoleSpec describes a person's role assignment. An empty Role represents no
// console role.
type RoleSpec struct {
	UserID       uuid.UUID
	Role         string
	CustomRoleID uuid.NullUUID
	Source       string
	EventID      uuid.NullUUID
}

// ScopeSpec describes a person's device-group scope. Limited false means
// fleet-wide; Limited true with empty GroupIDs means an empty limit covering
// zero devices.
type ScopeSpec struct {
	UserID      uuid.UUID
	Limited     bool
	SetByUserID uuid.NullUUID
	SetAt       time.Time
	GroupIDs    []uuid.UUID
}

// Record holds the stored role and scope state of one person.
type Record struct {
	RoleSpec
	ScopeSpec
}

// Create inserts a user row with the specified role fields and returns its ID.
// If spec.UserID is uuid.Nil, a new UUID is generated.
func Create(ctx context.Context, q Querier, spec RoleSpec) (uuid.UUID, error) {
	if q == nil {
		return uuid.Nil, errors.New("rolefixture: querier is required")
	}
	if spec.UserID == uuid.Nil {
		spec.UserID = uuid.New()
	}
	_, err := q.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,role_source,current_role_event_id,limited)
		SELECT id,$2::text,$3,NULLIF($4::text,''),$5,false FROM person WHERE $2::text<>''`,
		spec.UserID, spec.Role, nullUUIDArg(spec.CustomRoleID), spec.Source, nullUUIDArg(spec.EventID))
	if err != nil {
		return uuid.Nil, err
	}
	return spec.UserID, nil
}

// Set updates the role fields of an existing user.
func Set(ctx context.Context, q Querier, spec RoleSpec) error {
	if q == nil || spec.UserID == uuid.Nil {
		return errors.New("rolefixture: user ID and querier are required")
	}
	if spec.Role == "" {
		return Clear(ctx, q, spec.UserID)
	}
	tag, err := q.Exec(ctx, `MERGE INTO access_assignments a
		USING (SELECT id FROM users WHERE id=$1 AND removed_at IS NULL FOR UPDATE) u ON a.user_id=u.id
		WHEN MATCHED THEN UPDATE SET role=$2, custom_role_id=$3, role_source=NULLIF($4::text,''), current_role_event_id=$5
		WHEN NOT MATCHED THEN INSERT(user_id,role,custom_role_id,role_source,current_role_event_id,limited)
		VALUES(u.id,$2,$3,NULLIF($4::text,''),$5,false)`,
		spec.UserID, spec.Role, nullUUIDArg(spec.CustomRoleID), spec.Source, nullUUIDArg(spec.EventID))
	if err == nil && tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

// Clear removes the console role fields from an existing user.
func Clear(ctx context.Context, q Querier, userID uuid.UUID) error {
	if q == nil || userID == uuid.Nil {
		return errors.New("rolefixture: user ID and querier are required")
	}
	return q.QueryRow(ctx, `WITH person AS (SELECT id FROM users WHERE id=$1 FOR UPDATE),
		cleared AS (DELETE FROM access_assignments USING person WHERE user_id=person.id)
		SELECT id FROM person`, userID).Scan(&userID)
}

// SetScope writes or removes the device-group scope for an existing user.
func SetScope(ctx context.Context, q Querier, spec ScopeSpec) error {
	if q == nil || spec.UserID == uuid.Nil {
		return errors.New("rolefixture: user ID and querier are required")
	}
	var setter, at any
	var groups []uuid.UUID
	if spec.Limited {
		if !spec.SetByUserID.Valid || spec.SetByUserID.UUID == uuid.Nil {
			return errors.New("rolefixture: SetByUserID is required when Limited is true")
		}
		if spec.SetAt.IsZero() {
			spec.SetAt = time.Now()
		}
		setter, at, groups = spec.SetByUserID.UUID, spec.SetAt.UTC(), spec.GroupIDs
	}
	var assignment uuid.UUID
	return q.QueryRow(ctx, `WITH changed AS (
		UPDATE access_assignments SET limited=$2,set_by_user_id=$3,set_at=$4
		WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE) RETURNING id
	), wanted AS (SELECT DISTINCT unnest($5::uuid[]) AS group_id), removed AS (
		DELETE FROM access_assignment_groups USING changed WHERE assignment_id=changed.id
		AND NOT EXISTS (SELECT FROM wanted w WHERE w.group_id=access_assignment_groups.group_id)
	), added AS (
		INSERT INTO access_assignment_groups(assignment_id,group_id)
		SELECT id,group_id FROM changed CROSS JOIN wanted ON CONFLICT DO NOTHING
	) SELECT id FROM changed`, spec.UserID, spec.Limited, setter, at, groups).Scan(&assignment)
}

// Read returns the current role and scope state of userID.
func Read(ctx context.Context, q Querier, userID uuid.UUID) (Record, error) {
	if q == nil || userID == uuid.Nil {
		return Record{}, errors.New("rolefixture: user ID and querier are required")
	}
	return scanRecord(userID, q.QueryRow(ctx, `SELECT a.role,a.custom_role_id,a.role_source,a.current_role_event_id,
		coalesce(a.limited,false),a.set_by_user_id,a.set_at,
		ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY group_id)
		FROM users u LEFT JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1`, userID))
}

// PredecessorCreate writes a user row on the release A schema layout.
func PredecessorCreate(ctx context.Context, q Querier, spec RoleSpec) (uuid.UUID, error) {
	if q == nil {
		return uuid.Nil, errors.New("rolefixture: querier is required")
	}
	id := spec.UserID
	if id == uuid.Nil {
		id = uuid.New()
	}
	_, err := q.Exec(ctx, `INSERT INTO users (id, role, custom_role_id, role_source, current_role_event_id, state)
		VALUES ($1, NULLIF($2::text, ''), $3, NULLIF($4::text, ''), $5, 'active')`,
		id, spec.Role, nullUUIDArg(spec.CustomRoleID), spec.Source, nullUUIDArg(spec.EventID))
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// PredecessorSet updates the role fields on the release A schema layout.
func PredecessorSet(ctx context.Context, q Querier, spec RoleSpec) error {
	if q == nil || spec.UserID == uuid.Nil {
		return errors.New("rolefixture: user ID and querier are required")
	}
	tag, err := q.Exec(ctx, `UPDATE users
		SET role = NULLIF($2::text, ''),
		    custom_role_id = $3,
		    role_source = NULLIF($4::text, ''),
		    current_role_event_id = $5
		WHERE id = $1`,
		spec.UserID, spec.Role, nullUUIDArg(spec.CustomRoleID), spec.Source, nullUUIDArg(spec.EventID))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

// PredecessorClear clears the console role fields on the release A schema layout.
func PredecessorClear(ctx context.Context, q Querier, userID uuid.UUID) error {
	return PredecessorSet(ctx, q, RoleSpec{UserID: userID})
}

// PredecessorSetScope writes the personal scope tables on the release A schema layout.
func PredecessorSetScope(ctx context.Context, q Querier, spec ScopeSpec) error {
	if q == nil || spec.UserID == uuid.Nil {
		return errors.New("rolefixture: user ID and querier are required")
	}
	if !spec.Limited {
		_, err := q.Exec(ctx, `DELETE FROM user_device_group_scopes WHERE user_id = $1`, spec.UserID)
		return err
	}
	if !spec.SetByUserID.Valid || spec.SetByUserID.UUID == uuid.Nil {
		return errors.New("rolefixture: SetByUserID is required when Limited is true")
	}
	at := spec.SetAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if _, err := q.Exec(ctx, `INSERT INTO user_device_group_scopes (user_id, set_by_user_id, set_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE SET set_by_user_id = EXCLUDED.set_by_user_id, set_at = EXCLUDED.set_at`,
		spec.UserID, spec.SetByUserID.UUID, at); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `DELETE FROM user_device_group_scope_groups WHERE user_id = $1`, spec.UserID); err != nil {
		return err
	}
	if len(spec.GroupIDs) == 0 {
		return nil
	}
	groups := slices.Clone(spec.GroupIDs)
	slices.SortFunc(groups, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	groups = slices.Compact(groups)
	_, err := q.Exec(ctx, `INSERT INTO user_device_group_scope_groups (user_id, group_id)
		SELECT $1, group_id FROM unnest($2::uuid[]) AS requested(group_id)`,
		spec.UserID, groups)
	return err
}

// PredecessorRead reads the role and scope state on the release A schema layout.
func PredecessorRead(ctx context.Context, q Querier, userID uuid.UUID) (Record, error) {
	if q == nil || userID == uuid.Nil {
		return Record{}, errors.New("rolefixture: user ID and querier are required")
	}
	return scanRecord(userID, q.QueryRow(ctx, `SELECT u.role, u.custom_role_id, u.role_source, u.current_role_event_id,
		s.user_id IS NOT NULL, s.set_by_user_id, s.set_at,
		ARRAY(SELECT g.group_id FROM user_device_group_scope_groups g WHERE g.user_id = u.id ORDER BY g.group_id)
		FROM users u
		LEFT JOIN user_device_group_scopes s ON s.user_id = u.id
		WHERE u.id = $1`, userID))
}

func scanRecord(userID uuid.UUID, row pgx.Row) (Record, error) {
	var rec Record
	rec.RoleSpec.UserID = userID
	rec.ScopeSpec.UserID = userID
	var role, source pgtype.Text
	var setAt pgtype.Timestamptz
	var groups []uuid.UUID
	err := row.Scan(
		&role, &rec.CustomRoleID, &source, &rec.EventID,
		&rec.Limited, &rec.SetByUserID, &setAt, &groups,
	)
	if err != nil {
		return Record{}, err
	}
	if role.Valid {
		rec.Role = role.String
	}
	if source.Valid {
		rec.Source = source.String
	}
	if setAt.Valid {
		rec.SetAt = setAt.Time.UTC()
	}
	if rec.Limited {
		if groups == nil {
			groups = []uuid.UUID{}
		}
		rec.GroupIDs = groups
	}
	return rec, nil
}

// SetRoleSQL returns a SQL UPDATE statement fragment for trigger fixtures that
// assign a role to a user expression on the current storage layout.
func SetRoleSQL(userExpr, roleExpr string) string {
	return fmt.Sprintf("UPDATE access_assignments SET role = %s WHERE user_id = %s", roleExpr, userExpr)
}

func nullUUIDArg(id uuid.NullUUID) any {
	if !id.Valid {
		return nil
	}
	return id.UUID
}
