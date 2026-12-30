// Package rolefixture provides a minimal database fixture helper for creating,
// updating, scoping and reading user role state. It imports only driver and
// UUID packages so testdb and auth tests can share it without dependency cycles.
package rolefixture

import (
	"context"
	"errors"
	"fmt"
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
