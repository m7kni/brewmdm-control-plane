package deviceassignment

import (
	"context"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// DirectoryUser is a person who holds or has held a device (#1588). A person is
// the provider and the stable subject, never a name: a rename in the directory
// keeps the same person, and two people with one display name stay two. ID is
// the identity the console links to.
type DirectoryUser struct {
	ID        string  `json:"id"`
	Provider  string  `json:"provider"`
	SubjectID string  `json:"subjectId"`
	UserName  *string `json:"userName"`
	// DisplayName is the directory's own name for the person. A name an owner
	// typed for a console account is not one.
	DisplayName *string `json:"displayName"`
	// DirectoryActive is nil when the directory has not provisioned the person.
	DirectoryActive *bool `json:"directoryActive"`
	CurrentDevices  int64 `json:"currentDevices"`
}

// DirectoryUserDevice is one assignment of a device to a person, current or ended.
type DirectoryUserDevice struct {
	ID            string `json:"id"`
	DeviceID      string `json:"deviceId"`
	DeviceName    string `json:"deviceName"`
	DeviceRetired bool   `json:"deviceRetired"`
	// TargetKind is present for a native enrolment. Omitted means endpoint.
	TargetKind string     `json:"targetKind,omitempty"`
	Source     Source     `json:"source"`
	Verified   bool       `json:"verified"`
	StartedAt  time.Time  `json:"startedAt"`
	EndedAt    *time.Time `json:"endedAt"`
	EndReason  *string    `json:"endReason"`
}

// DevicePosition is a place in a person's device list, which has the current
// assignments first and each part newest first.
type DevicePosition struct {
	Current   bool
	StartedAt time.Time
	ID        string
}

// ListDirectoryUsers returns up to limit people who hold or have held a device,
// by name, after the person afterID names. search matches part of a user name or
// display name, or a whole subject.
func ListDirectoryUsers(ctx context.Context, db DBTX, search, afterID string, limit int64) ([]DirectoryUser, error) {
	if limit < 1 {
		return nil, ErrInvalidInput
	}
	if afterID != "" {
		if _, err := canonicalid.Read(afterID); err != nil {
			return nil, ErrInvalidInput
		}
	}
	return directoryUsers(ctx, db, search, afterID, "", limit)
}

// ReadDirectoryUser returns the person one identity belongs to. Any identity of
// the person resolves, so a link taken before the identity provider was replaced
// still opens them.
func ReadDirectoryUser(ctx context.Context, db DBTX, id string) (DirectoryUser, error) {
	if _, err := canonicalid.Read(id); err != nil {
		return DirectoryUser{}, ErrInvalidInput
	}
	found, err := directoryUsers(ctx, db, "", "", id, 1)
	if err != nil {
		return DirectoryUser{}, err
	}
	if len(found) != 1 {
		return DirectoryUser{}, ErrNotFound
	}
	return found[0], nil
}

// Native holders are admitted by the same predicate for the People count and
// for the reverse list. Historical native intervals stay on their own record.
const nativeDirectoryHolders = `SELECT a.id,a.target_enrolment_id,a.provider,a.subject_id,a.oidc_identity_id,
 COALESCE(d.model_family, 'Managed device') AS device_name,a.source,a.verified,a.started_at,a.ended_at,a.end_reason
FROM device_directory_assignments a
JOIN mdm_enrolments e ON e.id=a.target_enrolment_id
JOIN mdm_devices d USING (device_channel_id)
JOIN oidc_identities i ON i.id=a.oidc_identity_id AND i.issuer=a.provider AND i.subject=a.subject_id
JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer JOIN users u ON u.id=i.user_id
JOIN scim_identities s ON s.oidc_identity_id=i.id AND s.connection_id=i.connection_id
WHERE a.kind='user' AND a.verified AND a.ended_at IS NULL
  AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
  AND i.state='active' AND c.state='active' AND u.state='active' AND s.active
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)`

// directoryUsers reads only people an assignment names, so it shows no one a
// device record does not already show. It picks a person's identity by the order
// selectAssignment uses.
func directoryUsers(ctx context.Context, db DBTX, search, afterID, exactID string, limit int64) ([]DirectoryUser, error) {
	var after, exact any
	if afterID != "" {
		after = afterID
	}
	if exactID != "" {
		exact = exactID
	}
	pattern := ""
	if search != "" {
		pattern = "%" + strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(search) + "%"
	}
	rows, err := db.Query(ctx, `
WITH native_holders AS (`+nativeDirectoryHolders+`),
links AS (
	SELECT provider, subject_id, ended_at FROM device_directory_assignments WHERE kind='user' AND device_id IS NOT NULL
	UNION ALL SELECT provider, subject_id, ended_at FROM native_holders
), holders AS (
	SELECT provider, subject_id, count(*) FILTER (WHERE ended_at IS NULL) AS current_devices
	FROM links GROUP BY provider, subject_id
), identities AS (
	SELECT DISTINCT ON (holder.provider, holder.subject_id) identity.id, holder.provider, holder.subject_id, holder.current_devices,
		scim.user_name, scim.active AS directory_active,
		CASE WHEN person.display_name_source = 'scim' THEN person.display_name END AS display_name
	FROM holders holder
	JOIN oidc_identities identity ON identity.issuer = holder.provider AND identity.subject = holder.subject_id
	JOIN oidc_connections connection ON connection.id = identity.connection_id
	JOIN users person ON person.id = identity.user_id
	LEFT JOIN scim_identities scim ON scim.oidc_identity_id = identity.id
	ORDER BY holder.provider, holder.subject_id, (scim.id IS NOT NULL) DESC, (connection.state = 'active') DESC, scim.created_at DESC NULLS LAST, identity.created_at DESC, identity.id
), people AS (
	SELECT identities.*, lower(COALESCE(display_name, user_name, subject_id)) AS sort_key FROM identities
)
SELECT people.id::text, people.provider, people.subject_id, people.user_name, people.display_name, people.directory_active, people.current_devices
FROM people
WHERE ($1::uuid IS NULL OR (people.provider, people.subject_id) = (SELECT identity.issuer, identity.subject FROM oidc_identities identity WHERE identity.id = $1::uuid))
  AND ($2::text = '' OR people.user_name ILIKE $2::text ESCAPE E'\\' OR people.display_name ILIKE $2::text ESCAPE E'\\' OR people.subject_id = $3::text)
  AND ($4::uuid IS NULL OR (people.sort_key, people.id) > (
	SELECT anchor.sort_key, anchor.id FROM people anchor
	JOIN oidc_identities identity ON identity.issuer = anchor.provider AND identity.subject = anchor.subject_id
	WHERE identity.id = $4::uuid))
ORDER BY people.sort_key, people.id
LIMIT $5`, exact, pattern, search, after, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	found := []DirectoryUser{}
	for rows.Next() {
		var user DirectoryUser
		if err := rows.Scan(&user.ID, &user.Provider, &user.SubjectID, &user.UserName, &user.DisplayName, &user.DirectoryActive, &user.CurrentDevices); err != nil {
			return nil, ErrUnavailable
		}
		found = append(found, user)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return found, nil
}

// ListDirectoryUserDevices returns up to limit assignments of the person, after
// the given position when there is one.
func ListDirectoryUserDevices(ctx context.Context, db DBTX, user DirectoryUser, after *DevicePosition, limit int64) ([]DirectoryUserDevice, error) {
	if limit < 1 {
		return nil, ErrInvalidInput
	}
	var current, startedAt, id any
	if after != nil {
		if _, err := canonicalid.Read(after.ID); err != nil {
			return nil, ErrInvalidInput
		}
		current, startedAt, id = after.Current, after.StartedAt, after.ID
	}
	rows, err := db.Query(ctx, `
WITH native_holders AS (`+nativeDirectoryHolders+`),
links AS (
 SELECT a.id, a.device_id, endpoint.name, endpoint.retired_at IS NOT NULL AS retired, '' AS target_kind,
  a.source, a.verified, a.started_at, a.ended_at, a.end_reason
 FROM device_directory_assignments a JOIN managed_endpoints endpoint ON endpoint.id=a.device_id
 WHERE a.kind='user' AND a.provider=$1 AND a.subject_id=$2
 UNION ALL
 SELECT id, target_enrolment_id, device_name, false, 'enrolment', source, verified, started_at, ended_at, end_reason
 FROM native_holders WHERE provider=$1 AND subject_id=$2 AND oidc_identity_id=$7::uuid
)
SELECT id::text,device_id::text,name,retired,target_kind,source,verified,started_at,ended_at,end_reason
FROM links
WHERE $3::boolean IS NULL OR (ended_at IS NULL, started_at, id) < ($3::boolean, $4::timestamptz, $5::uuid)
ORDER BY (ended_at IS NULL) DESC, started_at DESC, id DESC LIMIT $6`, user.Provider, user.SubjectID, current, startedAt, id, limit, user.ID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	found := []DirectoryUserDevice{}
	for rows.Next() {
		var item DirectoryUserDevice
		var source string
		if err := rows.Scan(&item.ID, &item.DeviceID, &item.DeviceName, &item.DeviceRetired, &item.TargetKind, &source, &item.Verified, &item.StartedAt, &item.EndedAt, &item.EndReason); err != nil {
			return nil, ErrUnavailable
		}
		item.Source, item.StartedAt = Source(source), item.StartedAt.UTC()
		if item.EndedAt != nil {
			value := item.EndedAt.UTC()
			item.EndedAt = &value
		}
		found = append(found, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return found, nil
}
