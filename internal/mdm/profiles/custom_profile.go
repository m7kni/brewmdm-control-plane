package profiles

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

// managedPreferencesType carries settings for any preference domain.
const managedPreferencesType = "com.apple.ManagedClient.preferences"

// loginScriptsType carries scripts that a Mac runs at login and logout.
const loginScriptsType = "com.apple.mcxloginscripts"

// settingsFormEnvelope is every profile key the console's settings forms write.
var settingsFormEnvelope = []string{"PayloadContent", "PayloadDisplayName", "PayloadIdentifier", "PayloadScope", "PayloadType", "PayloadUUID", "PayloadVersion"}

// FromSettingsForm reports whether a profile holds only what the console's
// settings forms can build: one payload of a type that Apple's schema describes,
// in the plain envelope the forms write. Anything else is a custom profile. The
// forms build their profile in the browser and send it to the upload route, so
// the server can tell the two apart by content alone.
//
// A payload for a preference domain of the author's choosing has no schema, so
// it is custom whichever form or file it came from. So is a login script payload,
// which holds the author's own code.
func FromSettingsForm(raw []byte) bool {
	container, err := parseProfilePlist(raw)
	if err != nil || len(container.payloads) != 1 {
		return false
	}
	for _, key := range container.topLevelKeys {
		if !slices.Contains(settingsFormEnvelope, key) {
			return false
		}
	}
	payloadType := container.payloads[0].payloadType
	return payloadType != managedPreferencesType && payloadType != loginScriptsType && custompref.IsGeneratedProfileType(payloadType)
}

// RequireCustomProfileAuthority reserves profile imports, custom profiles,
// protected replacements and layer file claims to built-in Owner and Admin
// presets holding operations.create and software.manage fleet-wide. Custom
// roles with software.manage never satisfy this check. An agent credential
// keeps the operations.create grant of its route, and its issuing Owner must
// hold software.manage too.
func RequireCustomProfileAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true, authz.SoftwareManage)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	return requireBrowserCapability(ctx, tx, session, func(userID, sessionID uuid.UUID, now time.Time) error {
		return auth.RequireFleetAdministrativeCapability(ctx, tx, userID, sessionID, now, false, authz.OperationsCreate, authz.SoftwareManage)
	})
}

// RequireReplaceAuthority requires that authority when the newest library
// revision under an identifier is a custom profile. An upload under a known
// identifier becomes that profile's next revision, so a settings form could
// otherwise replace a custom profile. The lock is the one that numbers library
// revisions, held until tx ends.
func RequireReplaceAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string) error {
	if err := lockProfileDigest(ctx, tx, profileDeliveryDigest("brewmdm.mdm-library-profile-identifier/v1", []byte(identifier))); err != nil {
		return err
	}
	var newest []byte
	err := tx.QueryRow(ctx, `SELECT profile.raw_profile FROM mdm_profile_library_revisions revision
JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE revision.profile_identifier=$1 ORDER BY revision.revision DESC LIMIT 1`, identifier).Scan(&newest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if FromSettingsForm(newest) {
		return nil
	}
	return RequireCustomProfileAuthority(ctx, tx, session)
}
