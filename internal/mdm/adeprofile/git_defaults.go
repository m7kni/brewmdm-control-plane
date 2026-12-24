package adeprofile

// Platform defaults from the configuration repository, and who owns them.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DefaultResourceClass is the code ownership class of a platform default.
const DefaultResourceClass = "platform_default"

// DefaultPlatforms are the platforms that can have a default ADE profile.
var DefaultPlatforms = []string{"macos", "ios", "ipados"}

// DefaultResourceID is the identity a platform's default has in code ownership.
func DefaultResourceID(platform string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:ade-platform-default:"+platform))
}

// CurrentDefault is a platform's default as configuration from Git names it.
// Definition is the Git key of the ADE definition whose profile is chosen, and
// ProfileName names a chosen profile that no key holds. Both are empty when
// nothing is chosen.
type CurrentDefault struct {
	Platform    string `json:"platform"`
	Definition  string `json:"definition,omitempty"`
	ProfileName string `json:"profileName,omitempty"`
}

type defaultQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ReadDefault reads the default of platform for the account server.
func ReadDefault(ctx context.Context, q defaultQueryer, server, platform string) (CurrentDefault, error) {
	out := CurrentDefault{Platform: platform}
	var key, name *string
	err := q.QueryRow(ctx, `SELECT k.resource_key,p.definition->>'profile_name' FROM mdm_ade_profile_defaults f
JOIN mdm_ade_profiles p ON p.server_id=f.server_id AND p.profile_uuid=f.profile_uuid
LEFT JOIN (fleet_config_ade_definitions d JOIN mdm_ade_profile_changes c ON c.id=d.change_id
 JOIN fleet_config_resource_keys k ON k.resource_class='ade_definition' AND k.resource_id=d.id)
 ON d.server_id=f.server_id AND f.profile_uuid=CASE WHEN c.outcome='completed' THEN c.profile_uuid ELSE d.profile_uuid END
WHERE f.server_id=$1 AND f.platform=$2 ORDER BY k.resource_key LIMIT 1`, server, platform).Scan(&key, &name)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return CurrentDefault{}, ErrUnavailable
	case key != nil:
		out.Definition = *key
	case name != nil:
		out.ProfileName = *name
	}
	return out, nil
}

// DefaultLock names the advisory lock that every change of a platform's default
// takes.
func DefaultLock(platform string) string { return "brewmdm.ade-default/" + platform }

func lockDefault(ctx context.Context, tx pgx.Tx, platform string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, DefaultLock(platform))
	return err
}

// RequireDefaultWriterTx holds the person who applies, or who issued the apply
// credential, to the right the console asks for before it changes a platform
// default.
func RequireDefaultWriterTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID) error {
	err := auth.RequireActiveUserCapability(ctx, tx, actor, WriteCapability)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// DefaultWitness identifies the profile a platform defaults to now and the one
// its ADE definition would choose, so that a plan is stale once either changes.
func DefaultWitness(ctx context.Context, q defaultQueryer, server, platform, definition string) (string, error) {
	var witness string
	if err := q.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_build_array(p.profile_uuid,p.definition) FROM mdm_ade_profile_defaults f
  JOIN mdm_ade_profiles p ON p.server_id=f.server_id AND p.profile_uuid=f.profile_uuid
  WHERE f.server_id=$1 AND f.platform=$2),
 (`+publishedProfile+`))::text`, server, platform, definition).Scan(&witness); err != nil {
		return "", ErrUnavailable
	}
	return witness, nil
}

// publishedProfile is the profile the ADE definition of Git key $3 holds on the
// account $1. While Apple is still answering a change to the definition, this is
// the profile it published before.
const publishedProfile = `SELECT CASE WHEN c.outcome='completed' THEN c.profile_uuid ELSE d.profile_uuid END
FROM fleet_config_resource_keys k
JOIN fleet_config_ade_definitions d ON d.id=k.resource_id AND d.server_id=$1
JOIN mdm_ade_profile_changes c ON c.id=d.change_id
WHERE k.resource_class='ade_definition' AND k.resource_key=$3
 AND (c.outcome='completed' OR d.profile_uuid IS NOT NULL)`

// SetDefaultForApplyTx chooses the published profile of the ADE definition a
// Git key holds. It checks the administrator who issued the apply credential.
func (s *Service) SetDefaultForApplyTx(ctx context.Context, tx pgx.Tx, actor uuid.UUID, platform, definition string) error {
	if s == nil || tx == nil || actor == uuid.Nil || !slices.Contains(DefaultPlatforms, platform) {
		return ErrInvalid
	}
	if err := RequireDefaultWriterTx(ctx, tx, actor); err != nil {
		return err
	}
	server, err := registeredServer(ctx, tx)
	if err != nil {
		return err
	}
	if server == "" {
		return ErrNoToken
	}
	var profile string
	err = tx.QueryRow(ctx, `SELECT published.profile FROM (`+publishedProfile+`) AS published(profile) WHERE $2::text IS NOT NULL`, server, platform, definition).Scan(&profile)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := lockDefault(ctx, tx, platform); err != nil {
		return err
	}
	return s.writeDefault(ctx, tx, server, platform, &profile, actor, now)
}

// defaultOwnership adds, to each profile, who owns its platform's default.
func defaultOwnership(ctx context.Context, tx pgx.Tx, server string, profiles []Profile) error {
	owned := map[string]*codeownership.Metadata{}
	for _, platform := range DefaultPlatforms {
		id := DefaultResourceID(platform)
		metadata, err := codeownership.ReadTx(ctx, tx, DefaultResourceClass, id, nil)
		if err != nil {
			return err
		}
		if metadata == nil {
			continue
		}
		current, err := ReadDefault(ctx, tx, server, platform)
		if err != nil {
			return err
		}
		actual, err := json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "PlatformDefault", "key": metadata.ResourceKey, "desiredState": "present", "spec": current})
		if err != nil {
			return ErrUnavailable
		}
		if owned[platform], err = codeownership.ReadTx(ctx, tx, DefaultResourceClass, id, actual); err != nil {
			return err
		}
	}
	for i := range profiles {
		if metadata := owned[profiles[i].Platform]; metadata != nil {
			id := DefaultResourceID(profiles[i].Platform).String()
			profiles[i].DefaultOwnership, profiles[i].DefaultOwnershipID = metadata, &id
		}
	}
	return nil
}
