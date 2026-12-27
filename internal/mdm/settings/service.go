// Package settings produces audited Settings commands for iPhone and iPad,
// plus device-channel DeviceName on Mac. On a Shared iPad it also produces the
// SharedDeviceConfiguration item and the LogOutUser and DeleteUser commands.
package settings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/timezone"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/raster"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

var (
	ErrInvalid   = errors.New("invalid Settings command")
	ErrForbidden = errors.New("settings command authority required")
	ErrConflict  = errors.New("settings command conflicts with current state")
	ErrNotFound  = errors.New("settings target not found")
	// ErrConfirmation is an ErrInvalid: the typed ClearRestrictionsPassword
	// confirmation does not name this exact enrolment.
	ErrConfirmation = fmt.Errorf("%w: confirmation does not match", ErrInvalid)
)

// The commands and Settings items this producer admits. Kind is the Settings
// item for a Settings command and the command itself otherwise.
const (
	CommandSettings                  = devicename.Command
	CommandRefreshCellularPlans      = "RefreshCellularPlans"
	CommandClearRestrictionsPassword = "ClearRestrictionsPassword"
	CommandLogOutUser                = "LogOutUser"
	CommandDeleteUser                = "DeleteUser"

	ItemDataRoaming          = "DataRoaming"
	ItemPersonalHotspot      = "PersonalHotspot"
	ItemDeviceName           = devicename.Item
	ItemTimeZone             = timezone.Item
	ItemWallpaper            = "Wallpaper"
	ItemBluetooth            = "Bluetooth"
	ItemAppAnalytics         = "AppAnalytics"
	ItemDiagnosticSubmission = "DiagnosticSubmission"

	ItemSharedDeviceConfiguration = "SharedDeviceConfiguration"
)

// settingsItemKeys are the generated Apple key paths under Settings.<item>
// each admitted item sends; every one is validated against the target.
var settingsItemKeys = map[string][]string{
	ItemDataRoaming:          {"Item", "Enabled"},
	ItemPersonalHotspot:      {"Item", "Enabled"},
	ItemWallpaper:            {"Item", "Image", "Where"},
	ItemBluetooth:            {"Item", "Enabled"},
	ItemAppAnalytics:         {"Item", "Enabled"},
	ItemDiagnosticSubmission: {"Item", "Enabled"},
	// The keys a SharedDeviceConfiguration request sends depend on the
	// request; EligibleRequest checks each one.
	ItemSharedDeviceConfiguration: {"Item"},
}

// wallpaperScreens maps the closed API value to Apple's Where integer.
var wallpaperScreens = map[string]int{"lock": 1, "home": 2, "both": 3}

// Request is the closed union. Only the fields of the selected kind may be
// set; ValidRequest refuses any other field.
type Request struct {
	Command    string `json:"command"`
	Item       string `json:"item,omitempty"`
	Enabled    *bool  `json:"enabled,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
	// ExpectedDeviceID binds a Mac rename to the endpoint that initiated it.
	ExpectedDeviceID string `json:"expectedDeviceId,omitempty"`
	TimeZone         string `json:"timeZone,omitempty"`
	Image            []byte `json:"image,omitempty"`
	Screen           string `json:"screen,omitempty"`
	ESIMServerURL    string `json:"esimServerUrl,omitempty"`
	Confirmation     string `json:"confirmation,omitempty"`
	// SharedDevice is the SharedDeviceConfiguration item's settings.
	SharedDevice *SharedDevice `json:"sharedDevice,omitempty"`
	// UserName, DeleteAllUsers and ForceDeletion are DeleteUser's keys: one
	// user or every user, and whether to delete data still waiting to sync.
	UserName       string `json:"userName,omitempty"`
	DeleteAllUsers *bool  `json:"deleteAllUsers,omitempty"`
	ForceDeletion  *bool  `json:"forceDeletion,omitempty"`
}

// SharedDevice is Apple's SharedDeviceConfiguration Settings item for a
// Shared iPad. Each field is optional and sends only when set; the device
// keeps its current value for every key left out. AwaitUserConfiguration is
// deliberately absent: it holds each sign-in until a UserConfigured command
// on the user channel, which this server does not send yet.
type SharedDevice struct {
	QuotaSizeMegabytes                  *int64                         `json:"quotaSizeMegabytes,omitempty"`
	ResidentUsers                       *int64                         `json:"residentUsers,omitempty"`
	UserSessionTimeoutSeconds           *int64                         `json:"userSessionTimeoutSeconds,omitempty"`
	TemporarySessionTimeoutSeconds      *int64                         `json:"temporarySessionTimeoutSeconds,omitempty"`
	TemporarySessionOnly                *bool                          `json:"temporarySessionOnly,omitempty"`
	AuthenticatedTemporarySession       *AuthenticatedTemporarySession `json:"authenticatedTemporarySession,omitempty"`
	ManagedAppleAccountDomains          []string                       `json:"managedAppleAccountDomains,omitempty"`
	OnlineAuthenticationGracePeriodDays *int64                         `json:"onlineAuthenticationGracePeriodDays,omitempty"`
	SkipLanguageAndLocaleSetup          *bool                          `json:"skipLanguageAndLocaleSetup,omitempty"`
	PasscodeLockGracePeriodSeconds      *int64                         `json:"passcodeLockGracePeriodSeconds,omitempty"`
	AutoLockTimeSeconds                 *int64                         `json:"autoLockTimeSeconds,omitempty"`
}

// AuthenticatedTemporarySession configures Authenticated Guest Mode on Shared iPad.
// The optional passcode setting applies only to accounts with native authentication.
type AuthenticatedTemporarySession struct {
	Enabled                                   bool  `json:"enabled"`
	UseManagedAccountPasswordAsDevicePasscode *bool `json:"useManagedAccountPasswordAsDevicePasscode,omitempty"`
}

// Receipt names the command and, for Settings, the item; never the value set.
type Receipt struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	CommandUUID uuid.UUID `json:"commandUuid"`
	Command     string    `json:"command"`
	Item        *string   `json:"item"`
	State       string    `json:"state"`
	RequestedAt time.Time `json:"requestedAt"`
}
type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

// Kind is the Settings item, or the command for a non-Settings command.
func (r Request) Kind() string {
	if r.Command == CommandSettings {
		return r.Item
	}
	return r.Command
}

// IsSettingsItem reports whether the kind is sent as an Apple Settings item,
// rather than as a stand-alone command on the same API route.
func IsSettingsItem(kind string) bool {
	_, ok := settingsItemKeys[kind]
	return kind == ItemDeviceName || kind == ItemTimeZone || ok
}

// ConfirmationPhrase is the exact typed confirmation ClearRestrictionsPassword
// requires, bound to one enrolment so it cannot be replayed at another.
func ConfirmationPhrase(enrolment uuid.UUID) string {
	return "CLEAR RESTRICTIONS PASSWORD " + enrolment.String()
}

// ValidRequest checks the closed shape and each value. The confirmation's
// binding to the enrolment is checked by Enqueue.
func ValidRequest(r Request) bool {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		return false
	}
	if r.ExpectedDeviceID != "" {
		if !canonicalid.Valid(r.ExpectedDeviceID) || r.Command != CommandSettings || r.Item != ItemDeviceName {
			return false
		}
	}
	type fields struct {
		item, enabled, name, zone, image, screen, url, confirmation, shared, user, all, force bool
	}
	present := fields{r.Item != "", r.Enabled != nil, r.DeviceName != "", r.TimeZone != "", r.Image != nil, r.Screen != "", r.ESIMServerURL != "", r.Confirmation != "",
		r.SharedDevice != nil, r.UserName != "", r.DeleteAllUsers != nil, r.ForceDeletion != nil}
	switch r.Kind() {
	case ItemDataRoaming, ItemPersonalHotspot, ItemBluetooth, ItemAppAnalytics, ItemDiagnosticSubmission:
		return r.Command == CommandSettings && present == fields{item: true, enabled: true}
	case ItemDeviceName:
		return r.Command == CommandSettings && present == fields{item: true, name: true} && devicename.Valid(r.DeviceName, limits.DeviceNameUTF8Bytes)
	case ItemTimeZone:
		return r.Command == CommandSettings && present == fields{item: true, zone: true} && timezone.Valid(r.TimeZone)
	case ItemWallpaper:
		_, screen := wallpaperScreens[r.Screen]
		return r.Command == CommandSettings && present == fields{item: true, image: true, screen: true} && screen && validWallpaper(r.Image, limits)
	case CommandRefreshCellularPlans:
		return present == fields{url: true} && ValidESIMServerURL(r.ESIMServerURL)
	case CommandClearRestrictionsPassword:
		return present == fields{confirmation: true} && uint64(len(r.Confirmation)) <= limits.ConfirmationASCIIBytes &&
			!strings.ContainsFunc(r.Confirmation, func(c rune) bool { return c < ' ' || c > '~' })
	case ItemSharedDeviceConfiguration:
		return r.Command == CommandSettings && present == fields{item: true, shared: true} && validSharedDevice(*r.SharedDevice, limits)
	case CommandLogOutUser:
		return present == fields{}
	case CommandDeleteUser:
		// Apple's DeleteUser names one user, or every user with DeleteAllUsers
		// true; ForceDeletion is always explicit.
		if present == (fields{user: true, force: true}) {
			return validUserName(r.UserName, limits.UserNameUTF8Bytes)
		}
		return present == fields{all: true, force: true} && *r.DeleteAllUsers
	default:
		return false
	}
}

// validUserName admits a Shared iPad user name (a Managed Apple Account) as
// the device reports it in UserList, without surrounding space or controls.
func validUserName(value string, limit uint64) bool {
	return value != "" && uint64(len(value)) <= limit && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

var domainName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

// validSharedDevice checks each SharedDeviceConfiguration value against
// Apple's documented range and the limits file. At least one key is set.
// Session timeouts and the online authentication grace period accept 0,
// which Apple defines as no timeout and authenticate every time.
func validSharedDevice(s SharedDevice, limits adminapi.MDMSettingsLimits) bool {
	if len(sharedDeviceKeys(s)) == 0 {
		return false
	}
	maximum := int64(limits.SharedDeviceIntegerMaximum) // #nosec G115 -- the strict limits reader bounds it to a 32-bit integer.
	within := func(value *int64, minimum int64, zero bool) bool {
		return value == nil || (zero && *value == 0) || (*value >= minimum && *value <= maximum)
	}
	timeout := int64(limits.SharedDeviceSessionTimeoutMinimumSeconds)    // #nosec G115 -- bounded by the integer maximum.
	autoLock := int64(limits.SharedDeviceAutoLockMinimumSeconds)         // #nosec G115 -- bounded by the integer maximum.
	grace := int64(limits.SharedDevicePasscodeGracePeriodMaximumSeconds) // #nosec G115 -- bounded by the integer maximum.
	if !within(s.QuotaSizeMegabytes, 1, false) || !within(s.ResidentUsers, 1, false) ||
		!within(s.UserSessionTimeoutSeconds, timeout, true) || !within(s.TemporarySessionTimeoutSeconds, timeout, true) ||
		!within(s.OnlineAuthenticationGracePeriodDays, 1, true) || !within(s.AutoLockTimeSeconds, autoLock, false) ||
		(s.PasscodeLockGracePeriodSeconds != nil && (*s.PasscodeLockGracePeriodSeconds < 0 || *s.PasscodeLockGracePeriodSeconds > grace)) {
		return false
	}
	if s.ManagedAppleAccountDomains != nil {
		if len(s.ManagedAppleAccountDomains) == 0 || uint64(len(s.ManagedAppleAccountDomains)) > limits.ManagedAppleAccountDomainCount {
			return false
		}
		seen := map[string]bool{}
		for _, domain := range s.ManagedAppleAccountDomains {
			folded := strings.ToLower(domain)
			if uint64(len(domain)) > limits.ManagedAppleAccountDomainASCIIBytes || !domainName.MatchString(domain) || seen[folded] {
				return false
			}
			seen[folded] = true
		}
	}
	return true
}

// sharedDeviceKeys lists the Apple keys under Settings.SharedDeviceConfiguration
// that a request sends, as dotted paths below the item.
func sharedDeviceKeys(s SharedDevice) []string {
	var keys []string
	add := func(present bool, key string) {
		if present {
			keys = append(keys, key)
		}
	}
	add(s.QuotaSizeMegabytes != nil, "QuotaSize")
	add(s.ResidentUsers != nil, "ResidentUsers")
	add(s.UserSessionTimeoutSeconds != nil, "UserSessionTimeout")
	add(s.TemporarySessionTimeoutSeconds != nil, "TemporarySessionTimeout")
	add(s.TemporarySessionOnly != nil, "TemporarySessionOnly")
	if guest := s.AuthenticatedTemporarySession; guest != nil {
		keys = append(keys, "AuthenticatedTemporarySession", "AuthenticatedTemporarySession.Enabled")
		add(guest.UseManagedAccountPasswordAsDevicePasscode != nil, "AuthenticatedTemporarySession.UseManagedAccountPasswordAsDevicePasscode")
	}
	add(s.ManagedAppleAccountDomains != nil, "ManagedAppleIDDefaultDomains")
	add(s.OnlineAuthenticationGracePeriodDays != nil, "OnlineAuthenticationGracePeriod")
	add(s.SkipLanguageAndLocaleSetup != nil, "SkipLanguageAndLocaleSetupForNewUsers")
	if s.PasscodeLockGracePeriodSeconds != nil || s.AutoLockTimeSeconds != nil {
		keys = append(keys, "PasscodePolicy")
		add(s.PasscodeLockGracePeriodSeconds != nil, "PasscodePolicy.PasscodeLockGracePeriod")
		add(s.AutoLockTimeSeconds != nil, "PasscodePolicy.AutoLockTime")
	}
	return keys
}

func visibleASCII(value string) bool {
	return value != "" && !strings.ContainsFunc(value, func(c rune) bool { return c < '!' || c > '~' })
}

// validWallpaper bounds the encoded file and each image dimension without
// expanding the pixel data on the server.
func validWallpaper(data []byte, limits adminapi.MDMSettingsLimits) bool {
	return raster.BoundedFormat(data, limits.WallpaperImageBytes, limits.WallpaperImageDimensionPixels) != ""
}

// ValidESIMServerURL admits only an absolute, canonical HTTPS URL with a
// host and no credentials or fragment, within the limits bound.
func ValidESIMServerURL(value string) bool {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil || uint64(len(value)) > limits.ESIMServerURLASCIIBytes || !visibleASCII(value) || !strings.HasPrefix(value, "https://") || strings.Contains(value, "#") {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Opaque == "" && parsed.User == nil && parsed.Hostname() != "" && parsed.Fragment == "" && parsed.String() == value
}

func (s *Service) Enqueue(ctx context.Context, session auth.Session, enrolment uuid.UUID, r Request, key string) (Receipt, error) {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		return Receipt{}, err
	}
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil || !ValidRequest(r) || uint64(len(key)) < limits.IdempotencyKeyMinimumASCIIBytes || uint64(len(key)) > limits.IdempotencyKeyMaximumASCIIBytes || strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' }) {
		return Receipt{}, ErrInvalid
	}
	if r.Command == CommandClearRestrictionsPassword && r.Confirmation != ConfirmationPhrase(enrolment) {
		return Receipt{}, ErrConfirmation
	}
	// Own the explicit values for the lifetime of this transaction.
	if r.Enabled != nil {
		enabled := *r.Enabled
		r.Enabled = &enabled
	}
	r.Image = bytes.Clone(r.Image)
	r = r.cloneSharedIPadValues()
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Receipt{}, ErrForbidden
	}
	encoded, err := json.Marshal(struct {
		Enrolment uuid.UUID
		Request   Request
	}{enrolment, r})
	if err != nil {
		return Receipt{}, err
	}
	fingerprint := sha256.Sum256(encoded)
	digest := auth.OperationDigest(session, "brewmdm.mdm-settings-commands/v1:"+actor.String()+":"+key)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Apple Settings items are delegated by capability, and only for iPhone and
	// iPad. Non-Settings commands require administrative access.
	useCapability := r.Command == CommandSettings && r.ExpectedDeviceID == ""
	requireAuthority := func() error {
		if session.AgentGrant != nil {
			err := auth.RequireAgentGrant(ctx, tx, session, "", true)
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		now, e := store.DatabaseNow(ctx, tx)
		if e != nil {
			return e
		}
		if !useCapability {
			if e = auth.RequireNativeAdministrativeSession(ctx, tx, actor, sessionID, now); e != nil {
				return ErrForbidden
			}
			return nil
		}
		e = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, authz.MDMRemoteOperations)
		if errors.Is(e, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return e
	}
	// A rename takes the lifecycle prefix, then the group lease, then
	// locks the current authority. Check admission without locks up front.
	rename := r.Kind() == ItemDeviceName
	if rename {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return Receipt{}, err
		}
		switch {
		case session.AgentGrant != nil:
			err = auth.RequireAgentGrant(ctx, tx, session, "", false)
		case useCapability:
			err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.MDMRemoteOperations)
		default:
			err = auth.RequireOIDCAdministrativeSessionRead(ctx, tx, actor, sessionID, now)
		}
		if err != nil {
			return Receipt{}, ErrForbidden
		}
	} else if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	var scopeErr error
	if r.ExpectedDeviceID != "" {
		scopeErr = lockRenameTarget(ctx, tx, enrolment, r.ExpectedDeviceID)
	} else {
		_, scopeErr = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	}
	if scopeErr != nil && !errors.Is(scopeErr, pgx.ErrNoRows) {
		return Receipt{}, scopeErr
	}
	if rename {
		if r.ExpectedDeviceID != "" {
			held, err := secrettarget.TryGroupWriter(ctx, tx)
			if err != nil {
				return Receipt{}, err
			}
			if !held {
				return Receipt{}, ErrConflict
			}
		} else if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return Receipt{}, err
		}
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if errors.Is(scopeErr, pgx.ErrNoRows) {
		return Receipt{}, ErrNotFound
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-settings-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return Receipt{}, err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	// Eligibility is intentionally rechecked before replay, unlike the older producer.
	fields := CommandFields(r)
	if err = validateTargetAndRights(ctx, tx, enrolment, r, requireAuthority, func(target schema.Target) error {
		if r.ExpectedDeviceID != "" && (target.OS != "macOS" || target.Platform != "macos" || target.ModelFamily != "Mac") {
			return ErrConflict
		}
		if rename {
			// A scope assignment may have committed since route admission.
			// Recheck the enrolment after taking the same lease as that writer.
			principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
			if err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return err
			}
			var op auth.Operation
			if useCapability && target.OS == "iOS" {
				op = auth.OperationFor("mdm.settings.rename", authz.MDMRemoteOperations)
			} else {
				op = auth.Operation{
					Key:   "mdm.settings.rename.owner",
					AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets()}},
				}
			}
			decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal, TokenUse: session.AgentUseID()}, op, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
			if err != nil {
				return err
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
			restricted, err := secrettarget.NameRestricted(ctx, tx, actor.String(), target.OS == "macOS")
			if err != nil {
				return err
			}
			if restricted {
				return ErrForbidden
			}
			// A manual rename always sends DeviceName and, on supported Macs,
			// the corresponding HostName when it is a valid DNS label.
			fields = devicename.DriftFields(target, r.DeviceName, "", "")
		}
		if useCapability && target.OS != "iOS" {
			// The same Settings union includes Mac rename. Once we have the
			// persisted target under lock, use the administrative predicate
			// here and at all remaining authority checks for that target.
			useCapability = false
			return requireAuthority()
		}
		return nil
	}); err != nil {
		return Receipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_settings_command_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		// The receipt read can wait: refresh authority before interpreting its state.
		if err = requireAuthority(); err != nil {
			return Receipt{}, err
		}
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return Receipt{}, ErrConflict
		}
		if uint64(len(storedBody)) > limits.ReceiptBytes {
			return Receipt{}, errors.New("invalid stored Settings receipt")
		}
		var result Receipt
		if err = json.Unmarshal(storedBody, &result); err != nil {
			return Receipt{}, err
		}
		if err = requireAuthority(); err != nil {
			return Receipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Receipt{}, err
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	// A serializable Git apply can take its snapshot before waiting on
	// the lease. Make it retry if it cannot see this new manual receipt.
	if rename {
		if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
			return Receipt{}, err
		}
	}
	commandID, commandUUID := uuid.New(), uuid.New()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": fields})
	if err != nil {
		return Receipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $7 THEN $8::text ELSE 'native_owner' END,$9)`, commandID, commandUUID.String(), r.Command, raw, now.Add(mdmcommand.DefaultCommandTTL), actor, useCapability && session.AgentGrant == nil, authz.MDMRemoteOperations, session.AgentUseID()); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID); err != nil {
		return Receipt{}, err
	}
	entry, err := audit.NewMDMSettingsCommandRequested(actor, enrolment, commandUUID, r.Command, r.Item, now)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Receipt{}, err
	}
	var item *string
	if r.Command == CommandSettings {
		item = &r.Item
	}
	result := Receipt{enrolment, commandUUID, r.Command, item, "queued", now.UTC()}
	body, err := json.Marshal(result)
	if err != nil {
		return Receipt{}, err
	}
	if uint64(len(body)) > limits.ReceiptBytes {
		return Receipt{}, errors.New("settings receipt exceeds limit")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_settings_command_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return Receipt{}, err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// lockRenameTarget treats the path as a proposed target, never a lookup hint
// for a replacement. Lock the current endpoint and try the channel without
// waiting, as manual unbind does. Scope that same channel, then re-read the
// complete association under both locks before any receipt (including replay).
func lockRenameTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, deviceID string) error {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return err
	}
	if err := mdmboundary.LockCorrelationChange(ctx, tx, channel, nil); err != nil {
		var pg *pgconn.PgError
		if errors.Is(err, mdmboundary.ErrTargetMutationSetChanged) || (errors.As(err, &pg) && pg.Code == "55P03") {
			return ErrConflict
		}
		return err
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel}})
	if err != nil {
		return err
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return ErrConflict
	}
	var matches bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_agent_device_correlations c
 JOIN managed_endpoints d ON d.id=c.agent_device_id AND d.status='active' AND d.platform='macos'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE c.device_channel_id=$1 AND c.agent_device_id=$2 AND c.status='verified'
 AND e.id=$3 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND e.enrolment_type='device' AND e.normalised_id=e.device_channel_id
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
   WHERE other.agent_device_id=d.id AND other.id<>c.id AND other.status IN ('verified','high'))
 AND NOT EXISTS (SELECT 1 FROM mdm_enrolments other WHERE other.device_channel_id=c.device_channel_id
   AND other.id<>e.id AND other.user_channel_id IS NULL AND other.enabled AND NOT other.checked_out)
 )`, channel, deviceID, enrolment).Scan(&matches)
	if err != nil {
		return err
	}
	if !matches {
		return ErrConflict
	}
	return nil
}

func validateTargetAndRights(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, r Request, requireAuthority func() error, authorizeTarget func(schema.Target) error) error {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return err
	}
	if err := mdmboundary.LockDeviceChannel(ctx, tx, channel); err != nil {
		return err
	}
	if err := requireAuthority(); err != nil {
		return err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return ErrConflict
	} else if err != nil {
		return err
	}
	var rights int64
	err := tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.device_channel_id=$2 AND e.enabled AND NOT e.checked_out FOR UPDATE OF e`, enrolment, channel).Scan(&rights)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if authorityErr := requireAuthority(); authorityErr != nil {
		return authorityErr
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	if err := authorizeTarget(target); err != nil {
		return err
	}
	return EligibleRequest(r, target, rights)
}

// cloneSharedIPadValues gives the request its own copy of the Shared iPad
// values, so a caller cannot change them after validation.
func (r Request) cloneSharedIPadValues() Request {
	clone := func(value *bool) *bool {
		if value == nil {
			return nil
		}
		copied := *value
		return &copied
	}
	r.DeleteAllUsers, r.ForceDeletion = clone(r.DeleteAllUsers), clone(r.ForceDeletion)
	if r.SharedDevice != nil {
		copied := *r.SharedDevice
		for _, field := range []**int64{&copied.QuotaSizeMegabytes, &copied.ResidentUsers, &copied.UserSessionTimeoutSeconds, &copied.TemporarySessionTimeoutSeconds, &copied.OnlineAuthenticationGracePeriodDays, &copied.PasscodeLockGracePeriodSeconds, &copied.AutoLockTimeSeconds} {
			if *field != nil {
				value := **field
				*field = &value
			}
		}
		copied.TemporarySessionOnly, copied.SkipLanguageAndLocaleSetup = clone(copied.TemporarySessionOnly), clone(copied.SkipLanguageAndLocaleSetup)
		if copied.AuthenticatedTemporarySession != nil {
			guest := *copied.AuthenticatedTemporarySession
			guest.UseManagedAccountPasswordAsDevicePasscode = clone(guest.UseManagedAccountPasswordAsDevicePasscode)
			copied.AuthenticatedTemporarySession = &guest
		}
		if copied.ManagedAppleAccountDomains != nil {
			copied.ManagedAppleAccountDomains = append([]string{}, copied.ManagedAppleAccountDomains...)
		}
		r.SharedDevice = &copied
	}
	return r
}

// EligibleRequest decides a whole request: its kind, as Eligible, and every
// further Apple key it sends, so an older iPadOS refuses a key it lacks.
func EligibleRequest(r Request, target schema.Target, rights int64) error {
	if err := Eligible(r.Kind(), target, rights); err != nil {
		return err
	}
	command, keys := r.Command, []string{}
	switch r.Kind() {
	case ItemSharedDeviceConfiguration:
		if r.SharedDevice == nil {
			return ErrInvalid
		}
		for _, key := range sharedDeviceKeys(*r.SharedDevice) {
			keys = append(keys, "Settings."+ItemSharedDeviceConfiguration+"."+key)
		}
	case CommandDeleteUser:
		if r.DeleteAllUsers != nil {
			keys = append(keys, "DeleteAllUsers")
		} else {
			keys = append(keys, "UserName")
		}
		keys = append(keys, "ForceDeletion")
	}
	for _, key := range keys {
		if err := schema.ValidateKey(schema.FamilyCommand, command, key, target); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	return nil
}

// Eligible decides one kind against the persisted target and issued rights:
// a device channel (system scope, Device Enrollment) on iOS, or macOS for
// DeviceName only, the generated Apple support of every key sent (supervision, OS version, Shared
// iPad and User Enrollment rules included) and the command's access right.
// DataRoaming and PersonalHotspot also need AllowQueryNetworkInformation:
// Apple's text requires it while the generated PersonalHotspot support entry
// omits it, so both issued bits are checked explicitly. Bluetooth needs only
// AllowSettings and supervision, which the generated support carries. Every refusal is an
// ErrInvalid wrapping the schema cause.
func Eligible(kind string, target schema.Target, rights int64) error {
	if kind == ItemDeviceName {
		if err := devicename.Eligible(target, rights); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return nil
	}
	if kind == ItemTimeZone {
		if err := timezone.Eligible(target, rights); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return nil
	}
	if target.OS != "iOS" || target.Channel != "device" || target.Scope != "system" || (target.Enrollment != "device" && target.Enrollment != "supervised") {
		return ErrInvalid
	}
	command, keys := kind, []string{}
	if itemKeys, isItem := settingsItemKeys[kind]; isItem {
		command = CommandSettings
		keys = append(keys, "Settings", "Settings."+kind)
		for _, key := range itemKeys {
			keys = append(keys, "Settings."+kind+"."+key)
		}
	} else if kind == CommandRefreshCellularPlans {
		keys = append(keys, "eSIMServerURL")
	} else if kind != CommandClearRestrictionsPassword && kind != CommandLogOutUser && kind != CommandDeleteUser {
		return ErrInvalid
	}
	right, err := schema.RequiredAccessRight(command, target)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err = schema.CheckAccessRight(rights, right); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if kind == ItemDataRoaming || kind == ItemPersonalHotspot {
		if err = schema.CheckAccessRight(rights, "AllowQueryNetworkInformation"); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	for _, key := range keys {
		if err = schema.ValidateKey(schema.FamilyCommand, command, key, target); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	if kind == ItemAppAnalytics || kind == ItemDiagnosticSubmission {
		// Apple marks these keys Shared iPad only. Require recorded
		// supervision too; the key metadata has no separate supervision flag.
		if !target.SupervisionKnown {
			return fmt.Errorf("%w: %w", ErrInvalid, schema.ErrKnownSupervisionRequired)
		}
		if !target.Supervised {
			return fmt.Errorf("%w: %w", ErrInvalid, schema.ErrSupervisionRequired)
		}
	}
	return nil
}

// CommandFields is the closed Apple command dictionary for a valid request.
func CommandFields(r Request) map[string]any {
	switch r.Kind() {
	case ItemDataRoaming, ItemPersonalHotspot, ItemBluetooth, ItemAppAnalytics, ItemDiagnosticSubmission:
		return settingsCommand(map[string]any{"Item": r.Item, "Enabled": *r.Enabled})
	case ItemDeviceName:
		return devicename.Fields(r.DeviceName)
	case ItemTimeZone:
		return timezone.Fields(r.TimeZone)
	case ItemWallpaper:
		return settingsCommand(map[string]any{"Item": r.Item, "Image": r.Image, "Where": wallpaperScreens[r.Screen]})
	case CommandRefreshCellularPlans:
		return map[string]any{"RequestType": CommandRefreshCellularPlans, "eSIMServerURL": r.ESIMServerURL}
	case ItemSharedDeviceConfiguration:
		return settingsCommand(sharedDeviceFields(*r.SharedDevice))
	case CommandLogOutUser:
		return map[string]any{"RequestType": CommandLogOutUser}
	case CommandDeleteUser:
		fields := map[string]any{"RequestType": CommandDeleteUser, "ForceDeletion": *r.ForceDeletion}
		if r.DeleteAllUsers != nil {
			fields["DeleteAllUsers"] = true
		} else {
			fields["UserName"] = r.UserName
		}
		return fields
	default:
		return map[string]any{"RequestType": CommandClearRestrictionsPassword}
	}
}

// sharedDeviceFields is the Apple SharedDeviceConfiguration dictionary with
// only the keys the request sets.
func sharedDeviceFields(s SharedDevice) map[string]any {
	item := map[string]any{"Item": ItemSharedDeviceConfiguration}
	integer := func(key string, value *int64) {
		if value != nil {
			item[key] = *value
		}
	}
	boolean := func(key string, value *bool) {
		if value != nil {
			item[key] = *value
		}
	}
	integer("QuotaSize", s.QuotaSizeMegabytes)
	integer("ResidentUsers", s.ResidentUsers)
	integer("UserSessionTimeout", s.UserSessionTimeoutSeconds)
	integer("TemporarySessionTimeout", s.TemporarySessionTimeoutSeconds)
	boolean("TemporarySessionOnly", s.TemporarySessionOnly)
	if guest := s.AuthenticatedTemporarySession; guest != nil {
		fields := map[string]any{"Enabled": guest.Enabled}
		if passcode := guest.UseManagedAccountPasswordAsDevicePasscode; passcode != nil {
			fields["UseManagedAccountPasswordAsDevicePasscode"] = *passcode
		}
		item["AuthenticatedTemporarySession"] = fields
	}
	if s.ManagedAppleAccountDomains != nil {
		item["ManagedAppleIDDefaultDomains"] = append([]string{}, s.ManagedAppleAccountDomains...)
	}
	integer("OnlineAuthenticationGracePeriod", s.OnlineAuthenticationGracePeriodDays)
	boolean("SkipLanguageAndLocaleSetupForNewUsers", s.SkipLanguageAndLocaleSetup)
	if s.PasscodeLockGracePeriodSeconds != nil || s.AutoLockTimeSeconds != nil {
		policy := map[string]any{}
		if s.PasscodeLockGracePeriodSeconds != nil {
			policy["PasscodeLockGracePeriod"] = *s.PasscodeLockGracePeriodSeconds
		}
		if s.AutoLockTimeSeconds != nil {
			policy["AutoLockTime"] = *s.AutoLockTimeSeconds
		}
		item["PasscodePolicy"] = policy
	}
	return item
}

func settingsCommand(item map[string]any) map[string]any {
	return map[string]any{"RequestType": CommandSettings, "Settings": []map[string]any{item}}
}
