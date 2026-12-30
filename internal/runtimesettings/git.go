package runtimesettings

// Settings from the configuration repository. They pass the same checks as a
// console save and are recorded in the same history and audit.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// repositorySettingPrefix is the repository connection itself. A commit must
// not point an installation at another repository.
const repositorySettingPrefix = "fleet.git."

// The reasons a registered setting is kept out of Git.
const (
	gitDecidesTrust  = "decides what this installation trusts or where it sends a credential, so set it in the console"
	gitDecidesAccess = "decides who gets in, so set it in the console"
)

// gitAdmitted lists the ordinary operating settings Git may set. A new setting
// is refused until it is added here; gitRefused records why one is not.
var gitAdmitted = []string{
	"advisory.providersEnabled",
	"compliance.criticalVulnerabilityGraceDays",
	"compliance.evidenceMaximumAgeSeconds",
	"compliance.minimumHomebrewVersion",
	"compliance.offlineDeadlineSeconds",
	"customAttributes.scriptIntervalSeconds",
	"endpointLogStream.perDeviceRefusedReceipts",
	"endpointLogStream.perDeviceStorageMiB",
	"endpointLogStream.perInstanceRefusedReceipts",
	"endpointLogStream.perInstanceStorageMiB",
	"homebrew.allowLocalWrites",
	"maintenance.quota.batchSize",
	"maintenance.quota.cadenceSeconds",
	"maintenance.transient.batchSize",
	"maintenance.transient.cadenceSeconds",
	"mdm.ade.activationLock",
	"mdm.ade.automaticRelease",
	"mdm.ade.defaultTimeZone",
	"mdm.ade.deviceNameTemplate",
	"mdm.ade.fullSyncIntervalDays",
	"mdm.ade.macosMinimumVersion",
	"mdm.ade.migrationHoldMinutes",
	"mdm.ade.syncIntervalSeconds",
	"mdm.appAutoPatch.rolloutOptIn",
	"mdm.declarative.automaticEnablement",
	"mdm.enrolment.identityRenewalDays",
	"mdm.fileVault.rotateAfterReveal",
	"mdm.fileVault.rotateAfterRevealDelaySeconds",
	"mdm.freshMac.releaseChannel",
	"mdm.inventory.certificateExpiryThresholdDays",
	"mdm.inventory.certificateListCadenceSeconds",
	"mdm.inventory.deviceInformationCadenceSeconds",
	"mdm.inventory.hideInactiveAfterDays",
	"mdm.inventory.installedApplicationsCadenceSeconds",
	"mdm.inventory.profileListCadenceSeconds",
	"mdm.inventory.securityInfoCadenceSeconds",
	"mdm.localAdmin.maximumAgeDays",
	"mdm.localAdmin.revealDelaySeconds",
	"mdm.lostMode.locationRetentionSeconds",
	"notifications.endpointStoppedReportingSeconds",
	"notifications.purchasingExpiryAlarmDays",
	"organisation.displayName",
	"organisation.helpDeskName",
	"organisation.helpText",
	"organisation.privacyPolicyLink",
	"organisation.supportEmail",
	"organisation.supportLink",
	"organisation.supportPhone",
	"packages.releaseCheckIntervalSeconds",
	"system.shutdownDrainSeconds",
	"vulnerabilities.remediationDays.critical",
	"vulnerabilities.remediationDays.high",
	"vulnerabilities.remediationDays.low",
	"vulnerabilities.remediationDays.medium",
}

// gitRefused lists the registered settings Git may not set, with the reason a
// plan gives.
var gitRefused = map[string]string{
	// They decide which app is given the server address and the app session.
	"mdm.managementApp.appStoreId": gitDecidesTrust,
	"mdm.managementApp.bundleId":   gitDecidesTrust,
	// It names a connection whose key is saved in one installation only.
	"mdm.appleBusiness.binding":            "names the Apple Business connection of one installation. Set it there in Settings > Setup",
	"fleet.git.repository":                 "is the repository connection, which only the console sets",
	"fleet.git.ref":                        "is the repository connection, which only the console sets",
	"fleet.git.environment":                "is the repository connection, which only the console sets",
	"apiTokens.ignoredProxyCookies":        gitDecidesAccess,
	"enrolmentPage.enabled":                gitDecidesAccess,
	"mdm.accountDriven.ipad":               gitDecidesAccess,
	"mdm.accountDriven.iphone":             gitDecidesAccess,
	"mdm.accountDriven.mac":                gitDecidesAccess,
	"enrolmentPage.scimGroups":             gitDecidesAccess,
	"sessions.absoluteLifetimeSeconds":     gitDecidesAccess,
	"sessions.idleTimeoutSeconds":          gitDecidesAccess,
	"auditStream.allowPrivateDestinations": gitDecidesTrust,
	"mdm.ade.platformSso.manifestUrl":      gitDecidesTrust,
	"mdm.ade.platformSso.profileUrl":       gitDecidesTrust,
	"mdm.ade.platformSso.profiles":         gitDecidesTrust,
	"mdm.ade.platformSso.tenant":           gitDecidesTrust,
	"mdm.enrolment.identityProtocol":       gitDecidesTrust,
	"mdm.freshMac.agentPackage":            gitDecidesTrust,
	"mdm.freshMac.preparationPackage":      gitDecidesTrust,
	"mdm.homebrewInstaller.pin":            gitDecidesTrust,
	"mdm.push.signingEndpoint":             gitDecidesTrust,
	"packages.approvedPublisherTeams":      gitDecidesTrust,
}

// GitDefinition answers the definition of a setting Git may set, or why it may
// not. Only an admitted, registered setting qualifies. A sealed value is never
// registered: replaceSealed refuses a registered key and every key it was not
// told about.
func GitDefinition(key string) (*Definition, string) {
	if slices.Contains(sealedRowKeys, key) {
		return nil, "is a saved connection or credential, which stays out of Git"
	}
	if reason := gitRefused[key]; reason != "" {
		return nil, reason
	}
	if strings.HasPrefix(key, repositorySettingPrefix) {
		return nil, "is the repository connection, which only the console sets"
	}
	definition, ok := Shipped.Lookup(key)
	if !ok {
		return nil, "is not a setting this release has"
	}
	if !slices.Contains(gitAdmitted, key) {
		return nil, "is not a setting Git may set"
	}
	return definition, ""
}

// SettingResourceID is the identity a setting has in code ownership.
func SettingResourceID(key string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:setting:"+key))
}

// SettingResourceClass is the code ownership class of a setting.
const SettingResourceClass = "setting"

// gitDocument is the applied resource as the setting's value now reads, for
// comparison with what Git last asked for.
func gitDocument(resourceKey, setting string, value json.RawMessage) []byte {
	raw, err := json.Marshal(map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "Setting", "key": resourceKey,
		"desiredState": "present", "spec": map[string]any{"setting": setting, "value": value}})
	if err != nil {
		return nil
	}
	return raw
}

type settingQueryer interface {
	queryer
	QueryRow(context.Context, string, ...any) pgx.Row
}

// GitState is a setting's value in force and the revision of its stored row.
type GitState struct {
	Value    json.RawMessage
	Revision int64
}

func effectiveValue(definition *Definition, stored []byte) json.RawMessage {
	if canonical, err := definition.Canonical(stored); err == nil && !isFollowsDefaultMarker(stored) {
		return canonical
	}
	return definition.Default()
}

// ReadGit reads one setting that GitDefinition admits.
func ReadGit(ctx context.Context, q settingQueryer, definition *Definition) (GitState, error) {
	var stored []byte
	state := GitState{}
	err := q.QueryRow(ctx, `SELECT value, revision FROM runtime_settings WHERE key = $1`, definition.Key).Scan(&stored, &state.Revision)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return GitState{}, ErrUnavailable
	}
	state.Value = effectiveValue(definition, stored)
	return state, nil
}

// GitOutOfOrder names the first proposed setting that would break its ordered
// pair, once every proposed value is in force. It is empty when none would.
func GitOutOfOrder(ctx context.Context, q settingQueryer, proposed map[string]json.RawMessage) (string, error) {
	keys := make([]string, 0, len(proposed))
	for key := range proposed {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		definition, reason := GitDefinition(key)
		if reason != "" {
			continue
		}
		partner := definition.partner()
		if partner == nil {
			continue
		}
		held, ok := proposed[partner.Key]
		if !ok {
			state, err := ReadGit(ctx, q, partner)
			if err != nil {
				return "", err
			}
			held = state.Value
		}
		if !definition.orderedWith(proposed[key], held) {
			return key, nil
		}
	}
	return "", nil
}

// GitLocks lists the advisory locks to reserve before a Git apply begins.
// Both keys of an ordered pair share that order. The naming template uses
// the group lease inside the transaction instead.
func GitLocks(keys []string) []string {
	locks := []string{}
	for _, key := range keys {
		definition, reason := GitDefinition(key)
		if reason != "" {
			continue
		}
		// The template uses the group writer lease as its outer lock.
		// Its publication versions that lease for a serializable apply.
		if key == ADEDeviceNameTemplate.Key() {
			continue
		}
		locks = append(locks, settingLock(key))
		if partner := definition.partner(); partner != nil {
			locks = append(locks, settingLock(partner.Key))
		}
	}
	return locks
}

func settingLock(key string) string { return "brewmdm.runtime-settings/" + key }

func lockSetting(ctx context.Context, tx pgx.Tx, key string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, settingLock(key)); err != nil {
		return ErrUnavailable
	}
	return nil
}

// GitActor is who applies a value from the configuration repository. Session
// names a person in the console, and Use a token or agent credential that User
// issued. Exactly one of them is set.
type GitActor struct{ User, Session, Use uuid.UUID }

// ApplyGit saves a value the configuration repository asked for and records who
// applied it. The ordered pair is the caller's to check with GitOutOfOrder over
// the whole apply.
func ApplyGit(ctx context.Context, tx pgx.Tx, by GitActor, key string, value json.RawMessage) error {
	if by.User == uuid.Nil || (by.Session == uuid.Nil) == (by.Use == uuid.Nil) {
		return ErrForbidden
	}
	definition, reason := GitDefinition(key)
	if reason != "" {
		return ErrUnknownSetting
	}
	canonical, err := definition.Canonical(value)
	if err != nil {
		return ErrInvalidValue
	}
	if key == ADEDeviceNameTemplate.Key() {
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return err
		}
	}
	if err := auth.RequireActiveUserCapability(ctx, tx, by.User, WriteCapability); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	if err := requireNameTemplateAccess(ctx, tx, key, by.User); err != nil {
		return err
	}
	if err := checkAgainstState(ctx, tx, definition, canonical); err != nil {
		return err
	}
	if err := lockSetting(ctx, tx, key); err != nil {
		return err
	}
	before := definition.Default()
	var stored []byte
	var current int64
	err = tx.QueryRow(ctx, `SELECT value, revision FROM runtime_settings WHERE key = $1 FOR UPDATE`, key).Scan(&stored, &current)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	default:
		before = effectiveValue(definition, stored)
		if prior, priorErr := definition.Canonical(stored); priorErr == nil && !isFollowsDefaultMarker(stored) && string(prior) == string(canonical) {
			return nil
		}
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	at, next := now.UTC().Truncate(time.Microsecond), current+1
	var prior secrettarget.NameProtection
	if key == ADEDeviceNameTemplate.Key() {
		prior, err = secrettarget.ReadNameProtection(ctx, tx)
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at, agent_use_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = EXCLUDED.revision,
	updated_by_user_id = EXCLUDED.updated_by_user_id, updated_by_session_id = EXCLUDED.updated_by_session_id, updated_at = EXCLUDED.updated_at, agent_use_id = EXCLUDED.agent_use_id`,
		key, []byte(canonical), next, by.User, uuid.NullUUID{UUID: by.Session, Valid: by.Session != uuid.Nil}, at, uuid.NullUUID{UUID: by.Use, Valid: by.Use != uuid.Nil}); err != nil {
		return err
	}
	if key == ADEDeviceNameTemplate.Key() {
		if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
			return err
		}
		if err := prior.CloseNewlyProtectedRenames(ctx, tx, by.User, at); err != nil {
			return err
		}
	}
	fact := audit.RuntimeSettingChangeFact{Actor: by.User, Session: by.Session, Key: key, Revision: next, At: at}
	if by.Use != uuid.Nil {
		return recordDelegatedChange(ctx, tx, by.Use, fact, before, canonical)
	}
	return recordSettingChange(ctx, tx, auth.Session{}, fact, before, canonical)
}

// checkAgainstState holds a value to what else is stored, for every writer.
func checkAgainstState(ctx context.Context, tx pgx.Tx, definition *Definition, canonical json.RawMessage) error {
	if definition != PlatformSSOProfiles.Definition() {
		return nil
	}
	var conflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_profiles WHERE definition ? 'configuration_web_url' AND profile_uuid IN (SELECT jsonb_array_elements_text($1::jsonb)))`, canonical).Scan(&conflict); err != nil {
		return ErrUnavailable
	}
	if conflict {
		return ErrInvalidValue
	}
	return nil
}

// ownershipOf reads who owns a setting and whether its value still matches.
func ownershipOf(ctx context.Context, q settingQueryer, key string, value json.RawMessage) (*codeownership.Metadata, error) {
	id := SettingResourceID(key)
	owned, err := codeownership.ReadTx(ctx, q, SettingResourceClass, id, nil)
	if err != nil || owned == nil {
		return nil, err
	}
	return codeownership.ReadTx(ctx, q, SettingResourceClass, id, gitDocument(owned.ResourceKey, key, value))
}

func (view *SettingView) readOwnership(ctx context.Context, q settingQueryer) error {
	owned, err := ownershipOf(ctx, q, view.Key, view.Value)
	if err != nil {
		return ErrUnavailable
	}
	if owned != nil {
		id := SettingResourceID(view.Key).String()
		view.Ownership, view.OwnershipID = owned, &id
	}
	return nil
}
