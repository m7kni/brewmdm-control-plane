package profiles

import (
	"context"
	"errors"
	"slices"
	"strings"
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

// isTypedCustomPreferenceProfile reports whether raw matches the exact profile
// shape built by custompref.Build (SaveCustomPreference): one third-party
// preference-domain payload in the plain settings-form envelope carrying the
// deterministic profile/payload UUIDs and ".preferences" suffix derived from
// the profile identifier. FromSettingsForm deliberately stays false for this
// shape so raw uploads cannot bypass custom profile authority, and arbitrary
// custom profiles uploaded under the same identifier never match this check.
func isTypedCustomPreferenceProfile(raw []byte) bool {
	container, err := parseProfilePlist(raw)
	if err != nil || len(container.payloads) != 1 {
		return false
	}
	for _, key := range container.topLevelKeys {
		if !slices.Contains(settingsFormEnvelope, key) {
			return false
		}
	}
	payload := container.payloads[0]
	if payload.payloadType == managedPreferencesType || payload.payloadType == loginScriptsType || custompref.IsGeneratedProfileType(payload.payloadType) {
		return false
	}
	wantProfileUUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.custompref.profile.v1\x00"+container.identifier)).String()
	wantPayloadUUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.custompref.payload.v1\x00"+container.identifier)).String()
	payloadUUID, _ := stringField(payload.value, "PayloadUUID")
	payloadID, _ := stringField(payload.value, "PayloadIdentifier")
	return strings.EqualFold(container.uuid, wantProfileUUID) &&
		strings.EqualFold(payloadUUID, wantPayloadUUID) &&
		payloadID == container.identifier+".preferences"
}

// LockLibraryIdentifier takes the transaction-scoped advisory lock that
// serialises library revision numbering, replacement checks and local-item
// assignment checks for one PayloadIdentifier.
func LockLibraryIdentifier(ctx context.Context, tx pgx.Tx, identifier string) error {
	return lockProfileDigest(ctx, tx, profileDeliveryDigest("brewmdm.mdm-library-profile-identifier/v1", []byte(identifier)))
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
// revision (or newest stored profile if unnumbered) under an identifier is a
// custom profile. An upload under a known identifier becomes that profile's
// next revision, so a settings form could otherwise replace a custom profile.
// The lock is the one that numbers library revisions, held until tx ends.
func RequireReplaceAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string) error {
	return requireReplaceAuthority(ctx, tx, session, identifier, false)
}

// RequireReplaceAuthorityForCustomPreference is RequireReplaceAuthority for
// the validated typed custom-preference editor: later typed edits on a
// managed-preferences profile stay on operations.create while any other custom
// profile (such as login scripts or multi-payload uploads) remains protected.
func RequireReplaceAuthorityForCustomPreference(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string) error {
	return requireReplaceAuthority(ctx, tx, session, identifier, true)
}

func requireReplaceAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, identifier string, allowTypedManagedPreferences bool) error {
	if err := LockLibraryIdentifier(ctx, tx, identifier); err != nil {
		return err
	}
	var newest []byte
	err := tx.QueryRow(ctx, `SELECT profile.raw_profile FROM mdm_profile_library_revisions revision
JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE revision.profile_identifier=$1 ORDER BY revision.revision DESC LIMIT 1`, identifier).Scan(&newest)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles
WHERE profile_identifier=$1 AND source<>'layer_compiled'
ORDER BY created_at DESC, id DESC LIMIT 1`, identifier).Scan(&newest)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if FromSettingsForm(newest) || (allowTypedManagedPreferences && isTypedCustomPreferenceProfile(newest)) {
		return nil
	}
	return RequireCustomProfileAuthority(ctx, tx, session)
}
