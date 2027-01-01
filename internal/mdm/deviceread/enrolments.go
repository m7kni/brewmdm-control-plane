package deviceread

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentactivity"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type EnrolmentSummary struct {
	DeviceName  *string  `json:"deviceName,omitempty"`
	LogicalName **string `json:"logicalName,omitempty"`
	ModelName   *string  `json:"modelName,omitempty"`
	EnrolmentID string   `json:"enrolmentId"`
	Platform    *string  `json:"platform"`
	ModelFamily *string  `json:"modelFamily"`
	OSVersion   *string  `json:"osVersion"`
	State       string   `json:"state"`
	Correlation string   `json:"correlation"`
	// LastSeenAt is the later of the last Authenticate or TokenUpdate and the
	// last committed command connect, so a device that only polls for commands
	// does not read as silent.
	LastSeenAt time.Time `json:"lastSeenAt"`
	// CreatedAt is when this enrolment record was created.
	CreatedAt time.Time     `json:"createdAt"`
	APNS      EnrolmentAPNS `json:"apns"`
	// Inactivity is list presentation metadata, never enrolment authority.
	Inactivity *enrolmentactivity.Inactivity `json:"inactivity,omitempty"`
	// EnrolmentType is the stored enrolment type, a closed set.
	EnrolmentType string `json:"enrolmentType"`
	// Supervised is null when the device never reported supervision, which is
	// not the same as unsupervised.
	Supervised *bool `json:"supervised"`
	// ADE is true when the enrolment came through automated device enrolment.
	ADE bool `json:"ade"`
	// BootstrapEscrow is present or absent for a device-channel enrolment that
	// can escrow a bootstrap token, and not-applicable for the two User
	// Enrollment types, which never do.
	BootstrapEscrow string `json:"bootstrapEscrow"`
	// SerialNumber is the serial number the device reported when it enrolled.
	// It is null for a User Enrollment device, which never reports one, and
	// for a device that enrolled without one.
	SerialNumber *string `json:"serialNumber"`
	// InventorySearch contains only the reported network, battery and backup
	// search terms of this enrolment. It is populated on list reads only.
	InventorySearch []string `json:"inventorySearch,omitempty"`
	AssignedUser    *string  `json:"assignedUser,omitempty"`
	AssetTag        *string  `json:"assetTag,omitempty"`
	Department      *string  `json:"department,omitempty"`
	Location        *string  `json:"location,omitempty"`
}

// EnrolmentAPNS separates the last provider observation from later device contact.
// All fields are nil without an observation; contact is only compared for acceptance.
type EnrolmentAPNS struct {
	LastOutcome            *string    `json:"lastOutcome"`
	LastOutcomeAt          *time.Time `json:"lastOutcomeAt"`
	ContactAfterAcceptance *bool      `json:"contactAfterAcceptance"`
}

// Bootstrap escrow states reported on an enrolment summary.
const (
	BootstrapEscrowPresent       = "present"
	BootstrapEscrowAbsent        = "absent"
	BootstrapEscrowNotApplicable = "not-applicable"
)

type EnrolmentPage struct {
	Enrolments []EnrolmentSummary `json:"enrolments"`
	NextCursor *string            `json:"nextCursor"`
}
type EnrolmentAction struct {
	Action    string  `json:"action"`
	Available bool    `json:"available"`
	Reason    *string `json:"reason"`
	// The opt-in choices are qualified independently for each re-enrolment mode.
	WiFiProfiles        []destructive.ReturnWiFiChoice `json:"wifiProfiles,omitempty"`
	ProfileWiFiProfiles []destructive.ReturnWiFiChoice `json:"profileWifiProfiles,omitempty"`
}
type EnrolmentInventoryItem struct {
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	State      string          `json:"state"`
	Value      json.RawMessage `json:"value"`
	ObservedAt *time.Time      `json:"observedAt"`
}
type EnrolmentInventory struct {
	Status string                   `json:"status"`
	Items  []EnrolmentInventoryItem `json:"items"`
}

// EnrolmentManagementApp is what the management app last told the server.
type EnrolmentManagementApp struct {
	AppVersion *string   `json:"appVersion"`
	LastSeenAt time.Time `json:"lastSeenAt"`
}

func readEnrolmentManagementApp(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*EnrolmentManagementApp, error) {
	var app EnrolmentManagementApp
	err := tx.QueryRow(ctx, `SELECT app_version,last_seen_at FROM mdm_app_sessions
 WHERE enrolment_id=$1 AND last_seen_at IS NOT NULL ORDER BY last_seen_at DESC,id LIMIT 1`, enrolment).Scan(&app.AppVersion, &app.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	app.LastSeenAt = app.LastSeenAt.UTC()
	return &app, nil
}

type EnrolmentDetail struct {
	CheckInWarning string             `json:"checkInWarning,omitempty"`
	Enrolment      EnrolmentSummary   `json:"enrolment"`
	Inventory      EnrolmentInventory `json:"inventory"`
	// History is the latest retained lifecycle events for this exact record.
	History          []EnrolmentHistoryEvent `json:"enrolmentHistory,omitempty"`
	HistoryTruncated bool                    `json:"enrolmentHistoryTruncated,omitempty"`
	// InventoryAnswers is the last acknowledged reply per eligible read-only
	// query. UserList observation on a Mac or Shared iPad requires a valid list.
	InventoryAnswers map[string]*time.Time `json:"inventoryAnswers,omitempty"`
	// SharedIPadRoster is present only for an eligible active Shared iPad.
	SharedIPadRoster   *EnrolmentSharedIPadRoster `json:"sharedIpadRoster,omitempty"`
	DeclarativeStatus  string                     `json:"declarativeStatus"`
	DeclarativeChannel *MDMDeclarativeChannel     `json:"declarativeChannel,omitempty"`
	DeviceFacts        statusfacts.DeviceFacts    `json:"deviceFacts"`
	// StatusFacts holds current raw DDM evidence for organisation-managed iOS
	// device enrolments, including items that have no typed projection.
	StatusFacts            []MDMDeclarativeFact             `json:"statusFacts,omitempty"`
	Actions                []EnrolmentAction                `json:"actions"`
	RemoveManagement       *remoteops.RemoveManagementState `json:"removeManagement,omitempty"`
	AgentPackages          []appinstall.AgentPackageStatus  `json:"agentPackages,omitempty"`
	AgentPackagesTruncated bool                             `json:"agentPackagesTruncated,omitempty"`
	// LostMode is null unless the target is an iPhone or iPad, the Lost Mode
	// routes are composed and the session's role holds a Lost Mode capability.
	LostMode *EnrolmentLostMode `json:"lostMode"`
	// SettingsCommands lists the actions the signed-in user may request for
	// this target when the Settings commands route is composed.
	SettingsCommands *EnrolmentSettingsCommands `json:"settingsCommands"`
	// IntendedDeviceName is the current resolved ADE name, not a device report.
	IntendedDeviceName *string `json:"intendedDeviceName,omitempty"`
	// ChannelHold is whether the device channel refuses a profile from
	// another lineage, as the check-in rebind guard enforces it; null for a
	// retired enrolment, whose channel refuses every check-in except the
	// Authenticate of a freshly issued profile that brings the device back.
	ChannelHold *EnrolmentChannelHold `json:"channelHold"`
	// Identity is absent when there is no current issued management identity.
	Identity *EnrolmentIdentity `json:"identity,omitempty"`
	// InstalledApplications is the last acknowledged InstalledApplicationList
	// reply of an iPhone or iPad: managed and unmanaged apps for a supervised
	// or device-enrolled device, managed apps only under User Enrollment
	// (Apple's limit). It is null for any other platform.
	InstalledApplications *EnrolmentInstalledApplications `json:"installedApplications"`
	// Certificates lists every certificate the device reported, from its last
	// CertificateList reply and its declarative certificate status, each with
	// its expiry state against the shipped warning window.
	Certificates EnrolmentCertificates `json:"certificates"`
	// PersonallyOwned is true for a User Enrollment (BYOD) device, whose MDM
	// sees only managed apps and accounts. The console marks it and hides the
	// data an MDM cannot see on such a device.
	PersonallyOwned bool `json:"personallyOwned"`
	// FileVaultReveal locates the FileVault recovery key reveal. It is omitted
	// unless the reveal routes are mounted and the browser session holds
	// device-secrets.reveal on the channel's current Mac device enrolment.
	FileVaultReveal *EnrolmentFileVaultReveal `json:"fileVaultReveal,omitempty"`
	// ManagementApp is the last call of the management app on this iPhone or
	// iPad and the version it named. It is omitted until the app has signed in.
	ManagementApp *EnrolmentManagementApp `json:"managementApp,omitempty"`
	// EnrolledBy is the person who signed in on the enrolment page for the
	// profile this enrolment installed. It is omitted for any other enrolment.
	EnrolledBy *EnrolmentSignedInUser `json:"enrolledBy,omitempty"`
	// ManagedMigration is omitted unless this enrolment arrived by Apple's
	// managed migration.
	ManagedMigration *EnrolmentManagedMigration `json:"managedMigration,omitempty"`
	// ActivationLockAtEnrolment is what the mdm.ade.activationLock setting did for this
	// automated iPhone or iPad enrolment: pending, enabled, refused, unknown
	// or unavailable. It is omitted when the setting did not apply, and it is
	// never the device's current lock state.
	ActivationLockAtEnrolment string `json:"activationLockAtEnrolment,omitempty"`
	// TimeZoneAtEnrolment is what became of the default time zone sent for this
	// enrolment. It is omitted when none was sent.
	TimeZoneAtEnrolment *TimeZoneAtEnrolment `json:"timeZoneAtEnrolment,omitempty"`
}

// Channel hold states reported on the enrolment detail.
const (
	// ChannelHoldOpen: a newly installed profile from another lineage may
	// enrol the channel.
	ChannelHoldOpen = "open"
	// ChannelHoldHeld: refused until CheckOut, an Owner release or retirement.
	ChannelHoldHeld = "held"
	// ChannelHoldAwaitingTokenUpdate: a profile reinstalled after CheckOut or
	// release has Authenticated but not finished its first TokenUpdate; refused
	// until HeldUntil.
	ChannelHoldAwaitingTokenUpdate = "awaiting-token-update"
)

// EnrolmentChannelHold is the read form of mdm.DeviceChannelHold. HeldUntil
// is set only for awaiting-token-update and is the database time the hold
// lapses.
type EnrolmentChannelHold struct {
	State     string     `json:"state"`
	HeldUntil *time.Time `json:"heldUntil"`
}

func readEnrolmentChannelHold(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*EnrolmentChannelHold, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, id).Scan(&channel); err != nil {
		return nil, ErrUnavailable
	}
	hold, err := mdm.ReadDeviceChannelHold(ctx, tx, channel)
	if err != nil || hold.Held && hold.Enrolment != id {
		return nil, ErrUnavailable
	}
	switch {
	case !hold.Held:
		return &EnrolmentChannelHold{State: ChannelHoldOpen}, nil
	case hold.Until == nil:
		return &EnrolmentChannelHold{State: ChannelHoldHeld}, nil
	default:
		until := hold.Until.UTC()
		return &EnrolmentChannelHold{State: ChannelHoldAwaitingTokenUpdate, HeldUntil: &until}, nil
	}
}

// EnrolmentLostMode lists the Lost Mode actions the session's role may see and
// the commands the queue parked because the device answered 12078.
type EnrolmentLostMode struct {
	Actions []EnrolmentAction       `json:"actions"`
	Parked  []LostModeParkedCommand `json:"parked"`
}

// EnrolmentSettingsCommands lists Settings items and device commands with
// the server's availability for this target.
type EnrolmentSettingsCommands struct {
	Actions []EnrolmentAction `json:"actions"`
}

// Settings console actions and the producer kind each one gates on. A
// sharedIPad action is listed only for a Shared iPad, where Apple accepts it.
var settingsCommandActions = []struct {
	action, kind string
	sharedIPad   bool
}{
	{"device-name", settings.ItemDeviceName, false},
	{"time-zone", settings.ItemTimeZone, false},
	{"wallpaper", settings.ItemWallpaper, false},
	{"data-roaming", settings.ItemDataRoaming, false},
	{"personal-hotspot", settings.ItemPersonalHotspot, false},
	{"bluetooth", settings.ItemBluetooth, false},
	{"app-analytics", settings.ItemAppAnalytics, true},
	{"diagnostic-submission", settings.ItemDiagnosticSubmission, true},
	{"refresh-cellular-plans", settings.CommandRefreshCellularPlans, false},
	{"clear-restrictions-password", settings.CommandClearRestrictionsPassword, false},
	{"shared-device-configuration", settings.ItemSharedDeviceConfiguration, true},
	{"log-out-user", settings.CommandLogOutUser, true},
	{"delete-user", settings.CommandDeleteUser, true},
}

type LostModeParkedCommand struct {
	CommandUUID string    `json:"commandUuid"`
	Command     string    `json:"command"`
	ParkedAt    time.Time `json:"parkedAt"`
}

// Lost Mode console actions and the command each one gates on.
var lostModeActions = []struct{ action, command string }{
	{"enable-lost-mode", "EnableLostMode"},
	{"play-lost-mode-sound", "PlayLostModeSound"},
	{"request-location", "DeviceLocation"},
	{"disable-lost-mode", "DisableLostMode"},
	{"read-location", "DeviceLocation"},
}

// WithDestructiveRuntime records that the Lock, Erase and ClearPasscode routes
// are composed.
func (service *Service) WithDestructiveRuntime(enabled bool) *Service {
	service.destructiveRuntime = enabled
	return service
}

// WithSettingsCommandsRuntime records that the Settings commands route is
// composed; it ships on with MDM (#1566).
func (service *Service) WithSettingsCommandsRuntime(enabled bool) *Service {
	service.settingsCommandsRuntime = enabled
	return service
}

// WithLostModeRuntime records that the Lost Mode routes are composed.
func (service *Service) WithLostModeRuntime(enabled bool) *Service {
	service.lostModeRuntime = enabled
	return service
}

// WithEnrolmentRuntime records the mutation routes composed by the application.
// A schema-supported action is still unavailable when its runtime is absent.
func (service *Service) WithEnrolmentRuntime(inventory, declarative bool) *Service {
	service.inventoryRuntime, service.declarativeRuntime = inventory, declarative
	return service
}

// EnrolmentListState is the closed set of values the enrolment list accepts as
// its state filter. Each value other than all equals the state a summary
// reports; the empty value means active, which is the list's original shape.
type EnrolmentListState string

const (
	EnrolmentListActive     EnrolmentListState = "active"
	EnrolmentListDisabled   EnrolmentListState = "disabled"
	EnrolmentListCheckedOut EnrolmentListState = "checked-out"
	EnrolmentListRetired    EnrolmentListState = "retired"
	EnrolmentListAll        EnrolmentListState = "all"
)

// ParseEnrolmentListState accepts only the closed set; an empty string is not a
// value here, so a caller maps an absent parameter to active itself.
func ParseEnrolmentListState(value string) (EnrolmentListState, bool) {
	switch state := EnrolmentListState(value); state {
	case EnrolmentListActive, EnrolmentListDisabled, EnrolmentListCheckedOut, EnrolmentListRetired, EnrolmentListAll:
		return state, true
	}
	return "", false
}

// A retirement the device has come back from (a reinstatement) no longer
// counts: the record shows its current enrolment.
const enrolmentRetired = `EXISTS(SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))`

// enrolmentStateExpression is the one definition of the state a summary
// reports: retired wins over checked-out, which wins over enabled. The list
// filters on this expression so a row appears under exactly the state it shows.
const enrolmentStateExpression = `CASE WHEN ` + enrolmentRetired + ` THEN 'retired'
 WHEN e.checked_out THEN 'checked-out' WHEN e.enabled THEN 'active' ELSE 'disabled' END`

const enrolmentSummaryColumns = `e.id, target.platform, target.model_family, target.os_version,
 ` + enrolmentStateExpression + `,
 CASE WHEN e.enrolment_type IN ('user-enrollment-device','user-enrollment') THEN 'not-applicable' ELSE COALESCE(c.status,'pending') END, GREATEST(e.last_seen_at, conn.last_connect_at), e.created_at,
 e.enrolment_type, e.supervised, e.ade,
 CASE WHEN e.enrolment_type IN ('user-enrollment-device','user-enrollment') THEN 'not-applicable'
 WHEN EXISTS(SELECT 1 FROM mdm_device_escrow escrow WHERE escrow.device_channel_id=e.device_channel_id AND escrow.token_kind='bootstrap') THEN 'present' ELSE 'absent' END,
 device.serial_number, push.outcome, push.observed_at, names.device_name, names.logical_name, names.named_at IS NOT NULL, names.reported_model_name`

var enrolmentSummaryJoins = `
 JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id
 LEFT JOIN mdm_enrolment_connects conn ON conn.enrolment_id=e.id
 LEFT JOIN mdm_push_observations push ON push.enrolment_id=e.id
 LEFT JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id ` + mdminventory.EnrolmentNames("e.id")

// scan reads one row of enrolmentSummaryColumns.
func (item *EnrolmentSummary) scan(row pgx.Row, list bool) error {
	var logical *string
	var named bool
	columns := []any{&item.EnrolmentID, &item.Platform, &item.ModelFamily, &item.OSVersion, &item.State, &item.Correlation, &item.LastSeenAt, &item.CreatedAt,
		&item.EnrolmentType, &item.Supervised, &item.ADE, &item.BootstrapEscrow, &item.SerialNumber, &item.APNS.LastOutcome, &item.APNS.LastOutcomeAt, &item.DeviceName, &logical, &named, &item.ModelName}
	if list {
		columns = append(columns, &item.InventorySearch)
	}
	if err := row.Scan(columns...); err != nil {
		return err
	}
	// A saved clear must travel as null; omit only an unobserved, unset name.
	if named || logical != nil {
		item.LogicalName = &logical
	}
	item.LastSeenAt = item.LastSeenAt.UTC()
	item.CreatedAt = item.CreatedAt.UTC()
	item.APNS.LastOutcomeAt = utcTime(item.APNS.LastOutcomeAt)
	if item.APNS.LastOutcome != nil && *item.APNS.LastOutcome == "accepted" && item.APNS.LastOutcomeAt != nil {
		later := item.LastSeenAt.After(*item.APNS.LastOutcomeAt)
		item.APNS.ContactAfterAcceptance = &later
	}
	return nil
}

// Match the masked device read: names, serial numbers and raw inventory
// terms are neither returned nor searchable with a selected credential.
func (item *EnrolmentSummary) maskSelected() {
	item.DeviceName, item.LogicalName, item.SerialNumber, item.InventorySearch = nil, nil, nil, nil
}

// Keep selected access local to the enrolment list and detail. Other fleet
// readers (including command history) must not inherit this admission.
func (service *Service) withEnrolmentRead(ctx context.Context, session auth.Session, read func(pgx.Tx, auth.Actor) error) error {
	if session.SelectedGrant != nil {
		if service == nil || service.pool == nil || ctx == nil {
			return ErrForbidden
		}
		return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			actor, err := auth.ResolveSelectedActor(ctx, tx, session, "fleet:read")
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			if err != nil {
				return ErrUnavailable
			}
			return read(tx, actor)
		})
	}
	return service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		return read(tx, actor)
	})
}

// Enrolments lists the same projection as SearchEnrolments without a text filter.
func (service *Service) Enrolments(ctx context.Context, session auth.Session, cursor string, state EnrolmentListState, limits adminapi.Limits) (EnrolmentPage, error) {
	return service.SearchEnrolments(ctx, session, cursor, state, "", limits)
}

// SearchEnrolments filters the authorised projection before advancing its UUID
// keyset. It matches rendered identity fields and the existing inventory search terms.
func (service *Service) SearchEnrolments(ctx context.Context, session auth.Session, cursor string, state EnrolmentListState, search string, limits adminapi.Limits) (EnrolmentPage, error) {
	page := EnrolmentPage{Enrolments: []EnrolmentSummary{}}
	if state == "" {
		state = EnrolmentListActive
	}
	if uint64(len(search)) > limits.CursorUTF8Bytes || !utf8.ValidString(search) || strings.ContainsRune(search, 0) {
		return page, ErrInvalidInput
	}
	if _, valid := ParseEnrolmentListState(string(state)); !valid || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 || (cursor != "" && (!canonicalid.Valid(cursor) || uint64(len(cursor)) > limits.CursorUTF8Bytes)) {
		return page, ErrInvalidInput
	}
	after := uuid.Nil
	if cursor != "" {
		after, _ = canonicalid.Read(cursor)
	}
	err := service.withEnrolmentRead(ctx, session, func(tx pgx.Tx, actor auth.Actor) error {
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("mdm.deviceread.enrolments.list", authz.FleetRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		includeExtra := session.ReadGrant == nil && session.SelectedGrant == nil
		args := []any{after, limits.PageItems + 1, string(state), mdminventory.AdditionalInformationPaths(), strings.TrimSpace(search), includeExtra, actor.Principal.UserID, qualified, actor.TokenGroups, session.SelectedGrant == nil}
		includeInactivity := includeExtra && (state == EnrolmentListActive || state == EnrolmentListAll)
		var policy enrolmentactivity.Policy
		if includeInactivity {
			var err error
			policy, err = enrolmentactivity.ReadPolicy(ctx, tx, runtimesettings.NewStore(service.pool, runtimesettings.Shipped))
			if err != nil {
				return ErrUnavailable
			}
		}
		// Select visible active channels in UUID order before reading the
		// validation view and inventory. A channel has at most one correlation.
		from := " FROM mdm_enrolments e"
		if state == EnrolmentListActive && search == "" && !restricted {
			from = ` FROM (SELECT e.id, e.device_channel_id, e.user_channel_id, e.enabled, e.checked_out,
               e.last_seen_at, e.created_at, e.enrolment_type, e.supervised, e.ade
        FROM mdm_enrolments e
        WHERE e.id>$1 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
          AND NOT ` + enrolmentRetired + `
          AND NOT COALESCE((SELECT link.status='verified' FROM mdm_agent_device_correlations link
            WHERE link.device_channel_id=e.device_channel_id), false)
        ORDER BY e.id LIMIT $2) e`
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
  SELECT fleet, group_id FROM public.access_rows($7::uuid, $8::uuid[], false, $9::uuid[])
)
SELECT `+enrolmentSummaryColumns+`, inventory.terms`+from+enrolmentSummaryJoins+`
 CROSS JOIN LATERAL (SELECT ARRAY(
   SELECT term FROM (SELECT `+mdminventory.InformationSearchText+` AS term FROM mdm_inventory_facts f`+mdminventory.AcknowledgedInformationJoins+`
   WHERE f.enrolment_id=e.id AND f.request_type='DeviceInformation' AND f.path=ANY($4::text[])) observed
   WHERE term IS NOT NULL ORDER BY term) AS terms) inventory
 WHERE e.id>$1 AND e.user_channel_id IS NULL AND ($3::text='all' OR `+enrolmentStateExpression+`=$3::text)
 AND (c.agent_device_id IS NULL OR c.status<>'verified')
 AND (
   EXISTS (SELECT 1 FROM access_scope WHERE fleet)
   OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=e.id)
   OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
 )
 AND ($5::text='' OR strpos(lower(COALESCE(target.model_family, 'Unknown platform') || ' · ' || e.id::text),lower($5))>0
      OR ($10::boolean AND (strpos(lower(names.device_name),lower($5))>0 OR strpos(lower(names.logical_name),lower($5))>0))
      OR strpos(lower(names.model_name),lower($5))>0 OR strpos(lower(target.os_version),lower($5))>0
      OR ($10::boolean AND e.enrolment_type NOT IN ('user-enrollment-device','user-enrollment') AND strpos(lower(device.serial_number),lower($5))>0)
      OR ($6::boolean AND EXISTS (SELECT 1 FROM unnest(inventory.terms) AS observed(term) WHERE strpos(lower(term),lower($5))>0)))
 ORDER BY e.id LIMIT $2`, args...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item EnrolmentSummary
			if err := item.scan(rows, true); err != nil {
				return ErrUnavailable
			}
			if session.SelectedGrant != nil {
				item.maskSelected()
			}
			if includeInactivity {
				item.Inactivity = policy.Classify(item.State == "active", item.LastSeenAt)
			}
			page.Enrolments = append(page.Enrolments, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(page.Enrolments)) > limits.PageItems {
			page.Enrolments = page.Enrolments[:limits.PageItems]
			last := page.Enrolments[len(page.Enrolments)-1].EnrolmentID
			page.NextCursor = &last
		}
		if err := attachEnrolmentMetadata(ctx, tx, session, actor, page.Enrolments); err != nil {
			return err
		}
		return boundEnrolmentPage(&page, limits.ResponseBytes)
	})
	return page, err
}

// Keep assignment and operator fields behind their separate capability even
// when the caller may read the underlying fleet row.
func attachEnrolmentMetadata(ctx context.Context, tx pgx.Tx, session auth.Session, actor auth.Actor, items []EnrolmentSummary) error {
	if len(items) == 0 || session.SelectedGrant != nil {
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err = auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.FleetRead, authz.FleetMetadataRead, false); err != nil {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(items))
	byID := make(map[uuid.UUID]*EnrolmentSummary, len(items))
	for i := range items {
		id := uuid.MustParse(items[i].EnrolmentID)
		permitted, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.deviceread.enrolments.metadata", authz.FleetRead, authz.FleetMetadataRead)
		if err != nil {
			return err
		}
		if !permitted {
			continue
		}
		ids = append(ids, id)
		byID[id] = &items[i]
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT e.id,d.asset_tag,d.department,d.location,
 CASE WHEN a.kind='shared' THEN 'Shared device' WHEN s.active AND u.state='active' AND i.state='active' AND c.state='active'
 THEN COALESCE(CASE WHEN u.display_name_source='scim' THEN u.display_name END,s.user_name) END
 FROM mdm_enrolments e LEFT JOIN mdm_enrolment_operator_details d ON d.enrolment_id=e.id
 LEFT JOIN device_directory_assignments a ON a.target_enrolment_id=e.id AND a.ended_at IS NULL AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)
 LEFT JOIN oidc_identities i ON i.id=a.oidc_identity_id AND i.issuer=a.provider AND i.subject=a.subject_id
 LEFT JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer
 LEFT JOIN users u ON u.id=i.user_id
 LEFT JOIN scim_identities s ON s.oidc_identity_id=i.id AND s.connection_id=i.connection_id
 WHERE e.id=ANY($1::uuid[]) AND e.enrolment_type='device'`, ids)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var asset, dept, location, user *string
		if err := rows.Scan(&id, &asset, &dept, &location, &user); err != nil {
			return ErrUnavailable
		}
		item := byID[id]
		item.AssetTag, item.Department, item.Location, item.AssignedUser = asset, dept, location, user
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func boundEnrolmentPage(page *EnrolmentPage, maximum uint64) error {
	for {
		body, err := json.Marshal(page)
		if err != nil {
			return ErrUnavailable
		}
		if uint64(len(body)) <= maximum {
			return nil
		}
		if len(page.Enrolments) <= 1 {
			return ErrUnavailable
		}
		page.Enrolments = page.Enrolments[:len(page.Enrolments)-1]
		last := page.Enrolments[len(page.Enrolments)-1].EnrolmentID
		page.NextCursor = &last
	}
}

// EnrolmentEligibility is the lighter read of an enrolment's identity and
// action availability (including Lost Mode actions), without inventory,
// certificates, command history or declarative evidence.
type EnrolmentEligibility struct {
	Enrolment EnrolmentSummary   `json:"enrolment"`
	Actions   []EnrolmentAction  `json:"actions"`
	LostMode  *EnrolmentLostMode `json:"lostMode"`
	// VerifiedAgentDeviceID is a browser-only link to an independently readable agent.
	VerifiedAgentDeviceID *string `json:"verifiedAgentDeviceId,omitempty"`
}

func (service *Service) Enrolment(ctx context.Context, session auth.Session, enrolmentID string) (EnrolmentDetail, error) {
	return service.EnrolmentWithRuntime(ctx, session, enrolmentID, EnrolmentRuntime{})
}

func (service *Service) EnrolmentEligibility(ctx context.Context, session auth.Session, enrolmentID string) (EnrolmentEligibility, error) {
	return service.EnrolmentEligibilityWithRuntime(ctx, session, enrolmentID, EnrolmentRuntime{})
}

func readEnrolmentBase(ctx context.Context, tx pgx.Tx, actor auth.Actor, id uuid.UUID, summary *EnrolmentSummary) (mdminventory.IssuedRights, mdmschema.Target, error) {
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("mdm.deviceread.enrolment", authz.FleetRead),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id})
	if err != nil {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrNotFound
	}
	if decision.Result != auth.Permit {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrForbidden
	}
	err = summary.scan(tx.QueryRow(ctx, `SELECT `+enrolmentSummaryColumns+` FROM mdm_enrolments e`+enrolmentSummaryJoins+`
 WHERE e.id=$1 AND e.user_channel_id IS NULL`, id), false)
	if errors.Is(err, pgx.ErrNoRows) {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrNotFound
	}
	if err != nil {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrUnavailable
	}
	var issued mdminventory.IssuedRights
	if err := tx.QueryRow(ctx, `SELECT rights_kind,rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, id).Scan(&issued.Kind, &issued.Mask); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrUnavailable
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), id)
	if err != nil {
		return mdminventory.IssuedRights{}, mdmschema.Target{}, ErrUnavailable
	}
	return issued, target, nil
}

// EnrolmentEligibilityWithRuntime reads only the enrolment identity and
// action availability, applying the same device scope and eligibility rules as
// EnrolmentWithRuntime while skipping inventory, history, certificates and
// declarative evidence.
func (service *Service) EnrolmentEligibilityWithRuntime(ctx context.Context, session auth.Session, enrolmentID string, runtime EnrolmentRuntime) (EnrolmentEligibility, error) {
	id, err := parseUUID(enrolmentID)
	if err != nil {
		return EnrolmentEligibility{}, err
	}
	if session.SelectedGrant != nil {
		return EnrolmentEligibility{}, ErrForbidden
	}
	result := EnrolmentEligibility{Actions: []EnrolmentAction{}}
	err = service.withEnrolmentRead(ctx, session, func(tx pgx.Tx, actor auth.Actor) error {
		issued, target, err := readEnrolmentBase(ctx, tx, actor, id, &result.Enrolment)
		if err != nil {
			return err
		}
		eligibilityRuntime := EnrolmentRuntime{RemoteOperations: runtime.RemoteOperations}
		result.Actions, err = service.enrolmentActions(ctx, tx, session, actor, id, result.Enrolment.State, target, issued, eligibilityRuntime)
		if err != nil {
			return err
		}
		result.LostMode, err = service.enrolmentLostMode(ctx, tx, session, actor, id, result.Enrolment.State, target, issued.Mask, false)
		if err == nil && session.ReadGrant == nil && target.Platform == "macos" && result.Enrolment.EnrolmentType == "device" && target.Channel == "device" &&
			result.Enrolment.State == "active" && result.Enrolment.Correlation == "verified" {
			result.VerifiedAgentDeviceID = service.verifiedEnrolmentAgent(ctx, tx, session, id)
		}
		return err
	})
	return result, err
}

// EnrolmentWithRuntime reads the enrolment record with the optional routes the
// application composed (EnrolmentRuntime).
func (service *Service) EnrolmentWithRuntime(ctx context.Context, session auth.Session, enrolmentID string, runtime EnrolmentRuntime) (EnrolmentDetail, error) {
	id, err := parseUUID(enrolmentID)
	if err != nil {
		return EnrolmentDetail{}, err
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return EnrolmentDetail{}, ErrUnavailable
	}
	result := EnrolmentDetail{Inventory: EnrolmentInventory{Status: "unavailable", Items: []EnrolmentInventoryItem{}}, DeclarativeStatus: "unavailable", DeviceFacts: statusfacts.Unreported(), Actions: []EnrolmentAction{}, Certificates: unavailableCertificates()}
	err = service.withEnrolmentRead(ctx, session, func(tx pgx.Tx, actor auth.Actor) error {
		issued, target, err := readEnrolmentBase(ctx, tx, actor, id, &result.Enrolment)
		// A selected fleet read returns the authorised identity, never the
		// issuer's action eligibility, personal roster or command evidence.
		if err != nil {
			return err
		}
		if session.SelectedGrant != nil {
			result.Enrolment.maskSelected()
			return nil
		}
		result.History, result.HistoryTruncated, err = readEnrolmentHistory(ctx, tx, id, limits.PageItems)
		if err != nil {
			return err
		}
		rights := issued.Mask
		if rights != nil && result.Enrolment.State == "active" {
			if target.ADE {
				template := runtimesettings.ADEDeviceNameTemplate.GetOrDefault(ctx, runtimesettings.NewStore(service.pool, runtimesettings.Shipped).InTx(tx))
				result.IntendedDeviceName, err = devicename.Intended(ctx, tx, id, target, *rights, template)
				if err != nil {
					return ErrUnavailable
				}
			}
			storageSupported, _ := mdminventory.StorageGigabytesSupported(target.Platform, target.OSVersion)
			inventory, err := readEnrolmentInventory(ctx, tx, id, service.maximumItems, storageSupported)
			if err != nil {
				return err
			}
			result.Inventory = inventory
			result.InventoryAnswers, err = readInventoryAnswers(ctx, tx, id, target, issued)
			if err != nil {
				return ErrUnavailable
			}
			if _, eligible := result.InventoryAnswers["UserList"]; eligible && mdminventory.SharedIPadUserListTarget(target) {
				roster, err := readSharedIPadRoster(ctx, tx, id)
				if err != nil {
					return ErrUnavailable
				}
				result.SharedIPadRoster = &roster
				result.InventoryAnswers["UserList"] = roster.ObservedAt
			}
		}
		document, observed, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, id)
		if err != nil {
			return ErrUnavailable
		}
		if observed && result.Enrolment.State == "active" {
			result.DeviceFacts = document
			result.DeclarativeStatus = "observed"
		}
		budget := declarativeReadBudget{remaining: maximumDeclarativeReadBytes}
		result.PersonallyOwned = target.Enrollment == "user"
		if result.Enrolment.State == "active" {
			declarations, err := readMDMDeclarativeChannels(ctx, tx, "", &id, service.maximumItems)
			if err != nil || len(declarations.Channels) != 1 {
				return ErrUnavailable
			}
			result.DeclarativeChannel = &declarations.Channels[0]
			service.attachRetries(result.DeclarativeChannel)
		}
		if target.Platform == "ios" && !result.PersonallyOwned && result.Enrolment.State == "active" {
			result.StatusFacts, err = readMDMDeclarativeStatusFacts(ctx, mdmdb.New(tx), id, service.maximumItems, &budget, target)
			if err != nil {
				return ErrUnavailable
			}
		}
		result.AgentPackages, result.AgentPackagesTruncated, err = readAgentPackageHistory(ctx, tx, id, service.maximumItems, &budget)
		if err != nil {
			return ErrUnavailable
		}
		if mdmplatform.Mobile(target.Platform) {
			applications := EnrolmentInstalledApplications{Status: "unavailable", Items: []map[string]any{}}
			if result.Enrolment.State == "active" {
				if applications, err = readEnrolmentInstalledApplications(ctx, tx, id); err != nil {
					return err
				}
			}
			result.InstalledApplications = &applications
		}
		if result.Enrolment.State == "active" {
			if result.Certificates, err = readEnrolmentCertificates(ctx, tx, id); err != nil {
				return err
			}
		}
		result.DeviceFacts = platformDeviceFacts(result.DeviceFacts, target)
		result.Actions, err = service.enrolmentActions(ctx, tx, session, actor, id, result.Enrolment.State, target, issued, runtime)
		if err != nil {
			return err
		}
		if runtime.RemoteOperations && session.ReadGrant == nil {
			if remoteops.CanRemoveManagement(actor.Principal) {
				permitted, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.remoteops.remove-management", authz.DeviceDestructive)
				if err != nil {
					return err
				}
				if permitted {
					status, err := remoteops.ReadRemoveManagement(ctx, tx, id, result.Enrolment.State, target, rights)
					if err != nil {
						return ErrUnavailable
					}
					result.RemoveManagement = &status
				}
			}
		}
		result.LostMode, err = service.enrolmentLostMode(ctx, tx, session, actor, id, result.Enrolment.State, target, rights, true)
		if err != nil {
			return err
		}
		result.FileVaultReveal, err = enrolmentFileVaultReveal(ctx, tx, session, id, runtime)
		if err != nil {
			return err
		}
		if result.ManagementApp, err = readEnrolmentManagementApp(ctx, tx, id); err != nil {
			return err
		}
		if service.userEnrolment {
			if result.EnrolledBy, err = readEnrolmentSignedInUser(ctx, tx, id); err != nil {
				return err
			}
		}
		if result.ManagedMigration, err = readEnrolmentManagedMigration(ctx, tx, id); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT COALESCE(mdm_activation_lock_enrolment_outcome($1),'')`, id).Scan(&result.ActivationLockAtEnrolment); err != nil {
			return ErrUnavailable
		}
		if result.TimeZoneAtEnrolment, err = readTimeZoneAtEnrolment(ctx, tx, id); err != nil {
			return ErrUnavailable
		}
		result.SettingsCommands, err = service.enrolmentSettingsCommands(ctx, tx, session, actor, id, result.Enrolment.State, target, rights)
		if err != nil || result.Enrolment.State == "retired" {
			return err
		}
		result.ChannelHold, err = readEnrolmentChannelHold(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT reason FROM mdm_checkin_warnings WHERE enrolment_id=$1),'')`, id).Scan(&result.CheckInWarning); err != nil {
			return err
		}
		result.Identity, err = readEnrolmentIdentity(ctx, tx, id, runtimesettings.NewStore(service.pool, runtimesettings.Shipped).InTx(tx))
		return err
	})
	if err == nil && runtime.ReturnToService != nil {
		// Finish the detail snapshot before opening token custody. That path
		// must be able to run on a pool with a single connection.
		for i := range result.Actions {
			action := &result.Actions[i]
			if action.Action == "return-to-service" && action.Reason == nil {
				profileChoices, profileErr := runtime.ReturnToService.ReadProfileReturnChoices(ctx, session, id, limits.PageItems)
				action.ProfileWiFiProfiles = profileChoices
				readErr := profileErr
				if result.Enrolment.ADE {
					adeChoices, adeErr := runtime.ReturnToService.ReadADEReturnChoices(ctx, session, id, limits.PageItems)
					action.WiFiProfiles = adeChoices
					readErr = adeErr
					// If the ADE path is gated but the profile path qualified
					// everything except Wi-Fi, report the actionable refusal.
					var adeRefusal, profileRefusal *iosdestructive.Refusal
					if errors.As(adeErr, &adeRefusal) && adeRefusal.Code == iosdestructive.CodeReturnToServiceGated &&
						errors.As(profileErr, &profileRefusal) && profileRefusal.Code == iosdestructive.CodeReturnToServiceWiFiUnavailable {
						readErr = profileErr
					}
				}
				action.Available = len(action.WiFiProfiles) > 0 || len(action.ProfileWiFiProfiles) > 0
				if !action.Available {
					reason := returnChoicesRefusal(readErr)
					action.Reason = &reason
				}
				break
			}
		}
	}
	return result, err
}

func returnChoicesRefusal(err error) string {
	switch {
	case errors.Is(err, destructive.ErrForbidden):
		return "Device erase permission is required."
	case errors.Is(err, destructive.ErrProfileReturnIssuerRequired):
		return "Owner profile issuance permission is required."
	case errors.Is(err, destructive.ErrConfirmation):
		return "The device does not have a unique, current serial number."
	case errors.Is(err, destructive.ErrConflict):
		return "A Return to Service handoff is already pending."
	}
	if reason := iosdestructive.ReturnToServiceRefusalMessage(err); reason != "" {
		return reason
	}
	var refusal *iosdestructive.Refusal
	if errors.As(err, &refusal) && refusal.Code == iosdestructive.CodeEnrolmentInactive {
		return "Enrolment is not active."
	}
	return "Return to Service availability could not be checked."
}

func enrolmentActionPermitted(ctx context.Context, tx pgx.Tx, actor auth.Actor, id uuid.UUID, opKey string, capabilities ...authz.Capability) (bool, error) {
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor(opKey, capabilities...),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: id})
	if err != nil {
		return false, ErrUnavailable
	}
	return decision.Result == auth.Permit, nil
}

func (service *Service) enrolmentActions(ctx context.Context, tx pgx.Tx, session auth.Session, actor auth.Actor, id uuid.UUID, state string, target mdmschema.Target, issued mdminventory.IssuedRights, runtime EnrolmentRuntime) ([]EnrolmentAction, error) {
	rights := issued.Mask
	if session.ReadGrant != nil {
		return []EnrolmentAction{}, nil
	}
	canDestructive, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.destructive", authz.DeviceDestructive)
	if err != nil {
		return nil, err
	}
	canRemoteOps, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.remoteops", authz.MDMRemoteOperations)
	if err != nil {
		return nil, err
	}
	canShutdown, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.remoteops.shutdown", authz.MDMRemoteOperations, authz.DeviceDestructive)
	if err != nil {
		return nil, err
	}
	canOperationsCreate, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.inventory.refresh", authz.OperationsCreate)
	if err != nil {
		return nil, err
	}
	var ddmEnabled bool
	var token *string
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1), (SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1)`, id).Scan(&ddmEnabled, &token); err != nil {
		return nil, ErrUnavailable
	}
	actions := []EnrolmentAction{}
	list := []string{"inventory", "declarative-sync", "restart", "shutdown", "lock", "erase", "return-to-service"}
	if target.OS == "iOS" {
		list = []string{"inventory", "declarative-sync", "restart", "shutdown", "lock", "erase", "clear-passcode", "return-to-service"}
	}
	for _, action := range list {
		if command, destructiveAction := destructiveActionCommands[action]; destructiveAction {
			// Hidden, not merely disabled, without device.destructive.
			if !canDestructive {
				continue
			}
			reason := ""
			switch {
			case state != "active":
				reason = "Enrolment is " + state + "."
			case !service.destructiveRuntime:
				reason = "Action runtime is unavailable."
			default:
				reason = destructiveRefusalReason(ctx, tx, id, command, target, rights)
			}
			item := EnrolmentAction{Action: action, Available: reason == ""}
			if reason != "" {
				item.Reason = &reason
			}
			actions = append(actions, item)
			continue
		}
		reason := ""
		powerCommand := remoteops.MobilePowerCommand(action)
		isMac := target.OS == "macOS"
		switch {
		case state != "active":
			reason = "Enrolment is " + state + "."
		case runtime.RemoteOperations && powerCommand != "" && (isMac || target.OS == "iOS"):
			// These action rows are required by the enrolment response contract.
			// Keep them disabled without authority rather than omitting them.
			switch {
			case !canRemoteOps:
				reason = "MDM remote operations permission is required."
			case action == "shutdown" && !canShutdown:
				reason = "Device shutdown permission is required."
			case isMac:
				reason = remoteops.MacOperationRefusal(powerCommand, target, rights)
			default:
				var eligibilityErr error
				reason, eligibilityErr = remoteops.MobilePowerRefusal(ctx, tx, id, powerCommand, target, rights)
				if eligibilityErr != nil {
					return nil, ErrUnavailable
				}
			}
		case action == "return-to-service" && service.destructiveRuntime:
			// This is preflight readback only. Keep it out of destructiveActionCommands:
			// ordinary Erase is not a way to deliver a Return to Service request.
			switch {
			case !canDestructive:
				reason = "Device erase permission is required."
			case runtime.ReturnToService == nil || session.ReadGrant != nil:
				reason = returnToServiceReadback(target, rights)
			default:
				// No reason here means continue to the mode and Wi-Fi
				// checks after releasing the detail transaction.
				reason = iosdestructive.ReturnToServiceRefusalMessage(iosdestructive.CheckReturnToServiceTarget(target, rights))
			}
		case action != "inventory" && action != "declarative-sync":
			reason = "This action is not supported by this enrolment console."
		case action == "declarative-sync" && !ddmEnabled && target.OS == "macOS" && target.Channel == "device" && target.Scope == "system" && target.Supervised && mdmschema.Validate(mdmschema.FamilyDeclaration, "com.apple.configuration.package", target) == nil:
			// This readback is also used before the Mac is linked to an agent.
			reason = "Declarative management is not enabled. Enable it before sending the agent package."
		case action == "inventory" && !service.inventoryRuntime || action == "declarative-sync" && !service.declarativeRuntime:
			reason = "Action runtime is unavailable."
		case action == "inventory" && !canOperationsCreate:
			reason = "Operations create permission is required."
		case action == "declarative-sync" && !canRemoteOps:
			reason = "MDM remote operations permission is required."
		case action == "inventory":
			err := issued.RefreshQueryEligibility("DeviceInformation", target)
			if errors.Is(err, mdminventory.ErrForbidden) {
				reason = "Issued access rights do not permit this action."
			} else if err != nil {
				reason = "Canonical target does not support this action."
			}
		default:
			right, supportErr := mdmschema.RequiredAccessRight("DeclarativeManagement", target)
			if supportErr != nil || mdmschema.ValidateTarget(target) != nil {
				reason = "Canonical target does not support this action."
			} else if rights == nil || !mdmschema.AllowsAccessRight(*rights, right) {
				reason = "Issued access rights do not permit this action."
			} else if action == "declarative-sync" {
				refusal := declarativePreSyncRefusal(ddmEnabled, true, false, token, target)
				if refusal.Refused {
					reason = "Declarative sync unavailable: " + *refusal.Reason + "."
				}
			}
		}
		item := EnrolmentAction{Action: action, Available: reason == "" && action != "return-to-service"}
		if reason != "" {
			item.Reason = &reason
		}
		actions = append(actions, item)
	}
	return actions, nil
}

func (service *Service) enrolmentLostMode(ctx context.Context, tx pgx.Tx, session auth.Session, actor auth.Actor, id uuid.UUID, state string, target mdmschema.Target, rights *int64, includeParked bool) (*EnrolmentLostMode, error) {
	if session.ReadGrant != nil || !service.lostModeRuntime || target.OS != "iOS" {
		return nil, nil
	}
	manage, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.lost-mode.manage", authz.MDMLostModeManage)
	if err != nil {
		return nil, err
	}
	read, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.location.read", authz.MDMLocationRead)
	if err != nil {
		return nil, err
	}
	if !manage && !read {
		return nil, nil
	}
	// Lost Mode is routine on the signed-in session (owner decision P4,
	// #1550): the action is offered whatever the age of its proof.
	result := &EnrolmentLostMode{Actions: []EnrolmentAction{}, Parked: []LostModeParkedCommand{}}
	for _, item := range lostModeActions {
		if item.action == "read-location" && !read || item.action != "read-location" && !manage {
			continue
		}
		reason := ""
		switch {
		case state != "active":
			reason = "Enrolment is " + state + "."
		case target.Enrollment == "user":
			reason = "Not available for User Enrollment."
		default:
			if err := lostmode.Eligible(item.command, target); err != nil {
				if errors.Is(err, mdmschema.ErrSupervisionRequired) || errors.Is(err, mdmschema.ErrKnownSupervisionRequired) {
					reason = "Requires a supervised iPhone or iPad."
				} else {
					reason = "Canonical target does not support this action."
				}
			} else if item.action != "read-location" {
				right, rightErr := mdmschema.RequiredAccessRight(item.command, target)
				if rightErr != nil || rights == nil || !mdmschema.AllowsAccessRight(*rights, right) {
					reason = "Issued access rights do not permit this action."
				}
			}
		}
		action := EnrolmentAction{Action: item.action, Available: reason == ""}
		if reason != "" {
			action.Reason = &reason
		}
		result.Actions = append(result.Actions, action)
	}
	if !includeParked {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT command.command_uuid,command.request_type,q.parked_at FROM mdm_enrolment_queue q JOIN mdm_commands command ON command.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='parked' AND q.park_reason='lost-mode' ORDER BY q.parked_at DESC, command.command_uuid LIMIT $2`, id, service.maximumItems)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var item LostModeParkedCommand
		if err := rows.Scan(&item.CommandUUID, &item.Command, &item.ParkedAt); err != nil {
			return nil, ErrUnavailable
		}
		item.ParkedAt = item.ParkedAt.UTC()
		result.Parked = append(result.Parked, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

// enrolmentSettingsCommands mirrors routine authority and settings.Eligible
// against the persisted target and issued rights. Enqueue rechecks both under
// locks and reserves Mac naming and non-Settings commands to the Owner.
func (service *Service) enrolmentSettingsCommands(ctx context.Context, tx pgx.Tx, session auth.Session, actor auth.Actor, id uuid.UUID, state string, target mdmschema.Target, rights *int64) (*EnrolmentSettingsCommands, error) {
	if session.ReadGrant != nil || !service.settingsCommandsRuntime || (target.OS != "iOS" && target.OS != "macOS" && target.OS != "tvOS" && target.OS != "visionOS") {
		return nil, nil
	}
	owner, err := readerIsOwner(ctx, tx, session)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !owner {
		if target.OS != "iOS" {
			return nil, nil
		}
		permitted, err := enrolmentActionPermitted(ctx, tx, actor, id, "mdm.settings.command", authz.MDMRemoteOperations)
		if err != nil {
			return nil, err
		}
		if !permitted {
			return nil, nil
		}
	}
	nameRestricted, err := secrettarget.NameRestricted(ctx, tx, session.UserID, target.OS == "macOS")
	if err != nil {
		return nil, ErrUnavailable
	}
	result := &EnrolmentSettingsCommands{Actions: []EnrolmentAction{}}
	for _, item := range settingsCommandActions {
		if (target.OS != "iOS" && item.kind != settings.ItemDeviceName) || (item.sharedIPad && !target.SharedIPad) {
			continue
		}
		if !owner && !settings.IsSettingsItem(item.kind) {
			continue
		}
		reason := ""
		switch {
		case item.kind == settings.ItemDeviceName && nameRestricted:
			reason = secrettarget.AccessFieldHint
		case state != "active":
			reason = "Enrolment is " + state + "."
		case target.Enrollment == "user":
			reason = "Not available for User Enrollment."
		case rights == nil:
			reason = "Issued access rights do not permit this action."
		default:
			if err := settings.Eligible(item.kind, target, *rights); err != nil {
				switch {
				case errors.Is(err, mdmschema.ErrSupervisionRequired) || errors.Is(err, mdmschema.ErrKnownSupervisionRequired):
					reason = "Requires a supervised iPhone or iPad."
				case errors.Is(err, mdmschema.ErrAccessRightInsufficient):
					reason = "Issued access rights do not permit this action."
				default:
					reason = "Canonical target does not support this action."
				}
			}
		}
		action := EnrolmentAction{Action: item.action, Available: reason == ""}
		if reason != "" {
			action.Reason = &reason
		}
		result.Actions = append(result.Actions, action)
	}
	return result, nil
}

func readInventoryAnswers(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, target mdmschema.Target, issued mdminventory.IssuedRights) (map[string]*time.Time, error) {
	queries := []string{}
	answers := map[string]*time.Time{}
	for _, query := range mdminventory.QueryTypes() {
		if issued.RefreshQueryEligibility(query, target) == nil {
			answers[query] = nil
			// The Shared iPad roster supplies its own validated observation time.
			if query != "UserList" || !mdminventory.SharedIPadUserListTarget(target) {
				queries = append(queries, query)
			}
		}
	}
	if len(queries) == 0 {
		return answers, nil
	}
	// Use projection time for the Mac observation: a repeated reply can
	// update the result row, but cannot replace the projected list.
	rows, err := tx.Query(ctx, `SELECT c.request_type, max(COALESCE(f.observed_at,r.received_at))
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 JOIN mdm_command_results r ON r.queue_id=q.id AND r.command_id=q.command_id AND r.enrolment_id=q.enrolment_id
 LEFT JOIN mdm_inventory_facts f ON $3::boolean AND c.request_type='UserList'
  AND f.enrolment_id=q.enrolment_id AND f.command_id=q.command_id AND f.request_type=c.request_type AND f.path=$4
 WHERE q.enrolment_id=$1 AND q.state='acknowledged' AND r.status='Acknowledged' AND c.request_type=ANY($2::text[])
  AND (NOT $3 OR c.request_type<>'UserList' OR f.command_id IS NOT NULL)
 GROUP BY c.request_type`, enrolment, queries, target.OS == "macOS", mdminventory.MacUserListObservationPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var query string
		var received time.Time
		if err := rows.Scan(&query, &received); err != nil {
			return nil, err
		}
		answers[query] = utcTime(&received)
	}
	return answers, rows.Err()
}

// Read only allowlisted, typed values from a command still owned by this UUID
// and acknowledged on that current queue. Unproven rows
// are excluded rather than relabelled with the current enrolment's freshness.
func readEnrolmentInventory(ctx context.Context, tx pgx.Tx, id uuid.UUID, maximum uint64, storageSupported bool) (EnrolmentInventory, error) {
	result := EnrolmentInventory{Status: "observed", Items: []EnrolmentInventoryItem{}}
	rows, err := tx.Query(ctx, `SELECT f.path,CASE WHEN octet_length(f.value::text)<=$2 THEN f.value END,f.observed_at FROM mdm_inventory_facts f`+mdminventory.AcknowledgedInformationJoins+`
 WHERE f.enrolment_id=$1 AND f.request_type='DeviceInformation' AND f.path=ANY($3::text[])
 ORDER BY f.path LIMIT $4`, id, maximumDeclarativeReadBytes, safeEnrolmentPaths(), maximum+1)
	if err != nil {
		return result, ErrUnavailable
	}
	defer rows.Close()
	count := uint64(0)
	budget := declarativeReadBudget{remaining: maximumDeclarativeReadBytes}
	for rows.Next() {
		count++
		var path string
		var raw json.RawMessage
		var observed time.Time
		if err := rows.Scan(&path, &raw, &observed); err != nil {
			return result, ErrUnavailable
		}
		if budget.consume(raw) != nil || len(raw) == 0 {
			return result, ErrUnavailable
		}
		kind, ok := safeEnrolmentInformation[path]
		if !ok {
			continue
		}
		if kind == "gigabytes" {
			if !storageSupported || mdminventory.DecodeStorageGigabytes(raw) == nil {
				continue
			}
		} else if path == mdminventory.DeviceNamePath {
			// The legacy Mac projector can store non-string scalars for DeviceName.
			var name *string
			if json.Unmarshal(raw, &name) != nil || name == nil {
				continue
			}
		} else {
			var value any
			if json.Unmarshal(raw, &value) != nil {
				return result, ErrUnavailable
			}
			switch kind {
			case "string":
				if _, ok := value.(string); !ok {
					return result, ErrUnavailable
				}
			case "number":
				if v, ok := value.(float64); !ok || v < 0 || v > 1 {
					return result, ErrUnavailable
				}
			case "date":
				v, ok := value.(string)
				if !ok {
					return result, ErrUnavailable
				}
				if _, err := time.Parse(time.RFC3339, v); err != nil {
					return result, ErrUnavailable
				}
			case "boolean":
				if _, ok := value.(bool); !ok {
					return result, ErrUnavailable
				}
			}
		}

		state := "reported"
		if kind == "subscriptions" {
			raw, state, err = publicServiceSubscriptions(raw, maximum)
			if err != nil {
				return result, err
			}
		}
		result.Items = append(result.Items, EnrolmentInventoryItem{Name: path[len("DeviceInformation/QueryResponses/"):], Kind: kind, State: state, Value: raw, ObservedAt: utcTime(&observed)})
	}
	if rows.Err() != nil || count > maximum {
		return result, ErrUnavailable
	}
	if len(result.Items) == 0 {
		result.Status = "unavailable"
	}
	return result, nil
}

// EnrolmentInstalledApplications presents the stored InstalledApplicationList
// envelope. Status is observed (Items is the whole list), invalid (the last
// reply could not be stored as a list; Items is empty) or unavailable (no
// acknowledged reply). Each item holds only the generated response keys.
type EnrolmentInstalledApplications struct {
	Status        string           `json:"status"`
	ObservedAt    *time.Time       `json:"observedAt"`
	ObservedCount int              `json:"observedCount"`
	Items         []map[string]any `json:"items"`
}

// readEnrolmentInstalledApplications reads the envelope only from a command
// still owned by this enrolment and acknowledged on its current queue, as the
// DeviceInformation read does. An envelope larger than the read bound is
// refused, never truncated.
func readEnrolmentInstalledApplications(ctx context.Context, tx pgx.Tx, id uuid.UUID) (EnrolmentInstalledApplications, error) {
	result := EnrolmentInstalledApplications{Status: "unavailable", Items: []map[string]any{}}
	var raw []byte
	var observed time.Time
	err := tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(f.value::text)<=$3 THEN f.value::text END,f.observed_at FROM mdm_inventory_facts f
 JOIN mdm_commands command ON command.id=f.command_id AND command.request_type=f.request_type
 JOIN mdm_enrolment_queue q ON q.enrolment_id=f.enrolment_id AND q.command_id=f.command_id
 JOIN mdm_command_results r ON r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id AND r.queue_id=q.id AND q.state='acknowledged' AND r.status='Acknowledged'
 WHERE f.enrolment_id=$1 AND f.request_type='InstalledApplicationList' AND f.path=$2`, id, mdminventory.InstalledApplicationsPath, mdminventory.DeviceReadBytes()).Scan(&raw, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil || raw == nil {
		return result, ErrUnavailable
	}
	document, err := mdminventory.DecodeInstalledApplications(raw)
	if err != nil {
		return result, ErrUnavailable
	}
	result.ObservedAt, result.ObservedCount = utcTime(&observed), document.ObservedCount
	if document.State != "reported" {
		result.Status = "invalid"
		return result, nil
	}
	result.Status, result.Items = "observed", document.Items
	return result, nil
}

// InventoryInformationKinds lists public DeviceInformation item names and kinds.
func InventoryInformationKinds() map[string]string {
	kinds := make(map[string]string, len(safeEnrolmentInformation))
	for path, kind := range safeEnrolmentInformation {
		kinds[strings.TrimPrefix(path, "DeviceInformation/QueryResponses/")] = kind
	}
	return kinds
}

var safeEnrolmentInformation = func() map[string]string {
	kinds := mdminventory.AdditionalInformationKinds()
	for path, kind := range map[string]string{
		mdminventory.DeviceCapacityPath: "gigabytes", mdminventory.AvailableCapacityPath: "gigabytes", mdminventory.DeviceNamePath: "string",
		"DeviceInformation/QueryResponses/ServiceSubscriptions": "subscriptions",
		"DeviceInformation/QueryResponses/Model":                "string", "DeviceInformation/QueryResponses/ModelName": "string", "DeviceInformation/QueryResponses/OSVersion": "string", "DeviceInformation/QueryResponses/BuildVersion": "string", "DeviceInformation/QueryResponses/ProductName": "string",
		"DeviceInformation/QueryResponses/IsSupervised": "boolean", "DeviceInformation/QueryResponses/IsMDMLostModeEnabled": "boolean", "DeviceInformation/QueryResponses/IsActivationLockEnabled": "boolean", "DeviceInformation/QueryResponses/IsMultiUser": "boolean", "DeviceInformation/QueryResponses/IsNetworkTethered": "boolean", "DeviceInformation/QueryResponses/DataRoamingEnabled": "boolean", "DeviceInformation/QueryResponses/PersonalHotspotEnabled": "boolean",
	} {
		kinds[path] = kind
	}
	return kinds
}()

func safeEnrolmentPaths() []string {
	paths := make([]string, 0, len(safeEnrolmentInformation))
	for path := range safeEnrolmentInformation {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// Subscriber identifiers and phone numbers remain in the private inventory
// projection. This presentation exports only safe carrier/roaming observations.
func publicServiceSubscriptions(raw json.RawMessage, maximum uint64) (json.RawMessage, string, error) {
	var document struct {
		SchemaVersion int                          `json:"schemaVersion"`
		State         string                       `json:"state"`
		Items         []map[string]json.RawMessage `json:"items"`
	}
	if json.Unmarshal(raw, &document) != nil || document.SchemaVersion != 1 {
		return nil, "", ErrUnavailable
	}
	if document.State == "invalid" {
		if document.Items != nil {
			return nil, "", ErrUnavailable
		}
		return json.RawMessage(`{"schemaVersion":1,"state":"invalid","items":null}`), "invalid", nil
	}
	if document.State != "reported" || document.Items == nil || uint64(len(document.Items)) > maximum {
		return nil, "", ErrUnavailable
	}
	public := make([]map[string]any, 0, len(document.Items))
	for _, item := range document.Items {
		if item == nil {
			return nil, "", ErrUnavailable
		}
		safe := map[string]any{}
		for key, kind := range publicSubscriptionFields {
			value, present := item[key]
			if !present {
				continue
			}
			var decoded any
			if json.Unmarshal(value, &decoded) != nil {
				return nil, "", ErrUnavailable
			}
			if kind == "string" {
				if _, ok := decoded.(string); !ok {
					return nil, "", ErrUnavailable
				}
			} else {
				if _, ok := decoded.(bool); !ok {
					return nil, "", ErrUnavailable
				}
			}
			safe[key] = decoded
		}
		public = append(public, safe)
	}
	encoded, err := json.Marshal(struct {
		SchemaVersion int              `json:"schemaVersion"`
		State         string           `json:"state"`
		Items         []map[string]any `json:"items"`
	}{1, "reported", public})
	if err != nil {
		return nil, "", ErrUnavailable
	}
	return encoded, "reported", nil
}

var publicSubscriptionFields = map[string]string{"CarrierSettingsVersion": "string", "CurrentCarrierNetwork": "string", "SubscriberCarrierNetwork": "string", "CurrentMCC": "string", "CurrentMNC": "string", "Slot": "string", "IsDataPreferred": "boolean", "IsRoaming": "boolean", "IsVoicePreferred": "boolean"}

// destructiveActionCommands maps the console's destructive actions to their
// MDM command (device.destructive, D196-213/214).
var destructiveActionCommands = map[string]string{
	"lock":           destructive.CommandDeviceLock,
	"erase":          destructive.CommandEraseDevice,
	"clear-passcode": destructive.CommandClearPasscode,
}

var destructiveRefusalText = map[iosdestructive.Code]string{
	iosdestructive.CodeUnsupportedPlatform:    "Only a Mac with Apple silicon on macOS 27 or later, an iPhone or an iPad is supported.",
	iosdestructive.CodeInvalidTarget:          "Canonical target does not support this action.",
	iosdestructive.CodeUserChannel:            "Only the device channel can take this action.",
	iosdestructive.CodeUserEnrollment:         "User Enrollment does not permit this action.",
	iosdestructive.CodeSharedIPad:             "Shared iPad does not permit this action.",
	iosdestructive.CodeCommandUnavailable:     "Canonical target does not support this action.",
	iosdestructive.CodeAccessRightMissing:     "Issued access rights do not permit this action.",
	iosdestructive.CodeUnlockTokenUnavailable: "The device has not escrowed an unlock token for this enrolment.",
	iosdestructive.CodeEnrolmentInactive:      "Enrolment is not active.",
}

// destructiveRefusalReason is the read-side mirror of the service's gate. The
// service still decides under its own locks; this only explains availability.
func destructiveRefusalReason(ctx context.Context, tx pgx.Tx, id uuid.UUID, command string, target mdmschema.Target, rights *int64) string {
	if rights == nil {
		return destructiveRefusalText[iosdestructive.CodeAccessRightMissing]
	}
	var err error
	switch target.OS {
	case "iOS":
		_, err = iosdestructive.ReadPreflight(ctx, tx, command, id)
	case "macOS":
		var appleSilicon *bool
		if tx.QueryRow(ctx, `SELECT d.apple_silicon FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, id).Scan(&appleSilicon) != nil {
			return "Destructive action availability is unknown."
		}
		err = destructive.RequireMacIssuedAccessRight(command, destructive.MacTarget{Target: target, AppleSilicon: appleSilicon}, *rights)
	default:
		return destructiveRefusalText[iosdestructive.CodeUnsupportedPlatform]
	}
	if err == nil {
		return ""
	}
	var refusal *iosdestructive.Refusal
	if errors.As(err, &refusal) {
		if text, ok := destructiveRefusalText[refusal.Code]; ok {
			return text
		}
	}
	return "Destructive action availability is unknown."
}

// returnToServiceReadback explains why the operator cannot send an RTS command.
// The target is the latest stored snapshot, not send-time authority. In
// particular the recorded ADE enrolment flag cannot establish that the current
// Apple assignment and BrewMDM successor path support unattended re-enrolment.
func returnToServiceReadback(target mdmschema.Target, rights *int64) string {
	if err := iosdestructive.CheckReturnToServiceTarget(target, rights); err != nil {
		return iosdestructive.ReturnToServiceRefusalMessage(err)
	}
	const blocked = " Return to Service cannot be queued. A stored Wi-Fi profile is needed if Ethernet or cellular will not be available."
	if target.ADE {
		return "Automated Device Enrollment alone does not confirm unattended re-enrolment." + blocked
	}
	return "A direct MDM enrolment profile is required for unattended re-enrolment." + blocked
}

// platformDeviceFacts presents the typed document without the items the
// enrolment's platform never subscribes to, so a Mac read does not list the
// iOS-only items as unreported: it is the presentation-only version 6. The
// subscription registry decides which items belong; a platform whose
// subscription is only part of the registry (an iPhone) or that has none keeps
// the whole document.
func platformDeviceFacts(document statusfacts.DeviceFacts, target mdmschema.Target) statusfacts.DeviceFacts {
	view, _ := statusfacts.PlatformView(document, declarative.StatusItemsForTarget(target))
	return view
}
