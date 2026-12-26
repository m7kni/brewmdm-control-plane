package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

// mdmSettingsCommandSchema is the closed request object; settings.ValidRequest
// decides which fields each command and item takes.
var mdmSettingsCommandSchema = strictObject{fields: map[string]strictRule{
	"command": {kind: strictString}, "item": {kind: strictString}, "enabled": {kind: strictBoolean},
	"expectedDeviceId": {kind: strictString}, "deviceName": {kind: strictString}, "timeZone": {kind: strictString}, "image": {kind: strictString}, "screen": {kind: strictString},
	"esimServerUrl": {kind: strictString}, "confirmation": {kind: strictString},
	"sharedDevice": {kind: strictObjectKind, object: mdmSharedDeviceSchema},
	"userName":     {kind: strictString}, "deleteAllUsers": {kind: strictBoolean}, "forceDeletion": {kind: strictBoolean},
}, required: required("command")}

// mdmSharedDeviceSchema is the closed SharedDeviceConfiguration object; every
// key is optional and settings.ValidRequest bounds each value.
var mdmSharedDeviceSchema = strictObject{fields: map[string]strictRule{
	"authenticatedTemporarySession": {kind: strictObjectKind, object: strictObject{
		fields:   map[string]strictRule{"enabled": {kind: strictBoolean}, "useManagedAccountPasswordAsDevicePasscode": {kind: strictBoolean}},
		required: required("enabled"),
	}},
	"quotaSizeMegabytes": {kind: strictNumber}, "residentUsers": {kind: strictNumber},
	"userSessionTimeoutSeconds": {kind: strictNumber}, "temporarySessionTimeoutSeconds": {kind: strictNumber},
	"temporarySessionOnly": {kind: strictBoolean}, "managedAppleAccountDomains": {kind: strictStringArray},
	"onlineAuthenticationGracePeriodDays": {kind: strictNumber}, "skipLanguageAndLocaleSetup": {kind: strictBoolean},
	"passcodeLockGracePeriodSeconds": {kind: strictNumber}, "autoLockTimeSeconds": {kind: strictNumber},
}, required: required()}

// decodeMDMSharedDevice maps the strict SharedDeviceConfiguration object.
// Integers must be plain base-10 JSON integers.
func decodeMDMSharedDevice(raw json.RawMessage) (*settings.SharedDevice, bool) {
	fields, err := decodeStrictObject(raw, mdmSharedDeviceSchema)
	if err != nil {
		return nil, false
	}
	var s settings.SharedDevice
	if value, present := fields["authenticatedTemporarySession"]; present {
		if json.Unmarshal(value, &s.AuthenticatedTemporarySession) != nil {
			return nil, false
		}
	}
	for name, target := range map[string]**int64{"quotaSizeMegabytes": &s.QuotaSizeMegabytes, "residentUsers": &s.ResidentUsers,
		"userSessionTimeoutSeconds": &s.UserSessionTimeoutSeconds, "temporarySessionTimeoutSeconds": &s.TemporarySessionTimeoutSeconds,
		"onlineAuthenticationGracePeriodDays": &s.OnlineAuthenticationGracePeriodDays, "passcodeLockGracePeriodSeconds": &s.PasscodeLockGracePeriodSeconds,
		"autoLockTimeSeconds": &s.AutoLockTimeSeconds} {
		value, present := fields[name]
		if !present {
			continue
		}
		number, err := strconv.ParseInt(string(value), 10, 64)
		if err != nil {
			return nil, false
		}
		*target = &number
	}
	for name, target := range map[string]**bool{"temporarySessionOnly": &s.TemporarySessionOnly, "skipLanguageAndLocaleSetup": &s.SkipLanguageAndLocaleSetup} {
		value, present := fields[name]
		if !present {
			continue
		}
		var flag bool
		if json.Unmarshal(value, &flag) != nil {
			return nil, false
		}
		*target = &flag
	}
	if value, present := fields["managedAppleAccountDomains"]; present {
		var domains []string
		if json.Unmarshal(value, &domains) != nil || domains == nil {
			return nil, false
		}
		s.ManagedAppleAccountDomains = domains
	}
	return &s, true
}

// decodeMDMSettingsRequest maps the strict fields onto the closed union. A
// field given as the empty string stays present, so ValidRequest refuses it.
func decodeMDMSettingsRequest(fields map[string]json.RawMessage, imageLimit int) (settings.Request, bool) {
	var r settings.Request
	for name, target := range map[string]*string{"command": &r.Command, "item": &r.Item, "deviceName": &r.DeviceName, "expectedDeviceId": &r.ExpectedDeviceID, "timeZone": &r.TimeZone, "screen": &r.Screen, "esimServerUrl": &r.ESIMServerURL, "confirmation": &r.Confirmation, "userName": &r.UserName} {
		raw, present := fields[name]
		if !present {
			continue
		}
		value, ok := decodeJSONString(raw)
		if !ok || value == "" {
			return settings.Request{}, false
		}
		*target = value
	}
	for name, target := range map[string]**bool{"enabled": &r.Enabled, "deleteAllUsers": &r.DeleteAllUsers, "forceDeletion": &r.ForceDeletion} {
		raw, present := fields[name]
		if !present {
			continue
		}
		var flag bool
		if json.Unmarshal(raw, &flag) != nil {
			return settings.Request{}, false
		}
		*target = &flag
	}
	if raw, present := fields["sharedDevice"]; present {
		shared, ok := decodeMDMSharedDevice(raw)
		if !ok {
			return settings.Request{}, false
		}
		r.SharedDevice = shared
	}
	if raw, present := fields["image"]; present {
		encoded, ok := decodeJSONString(raw)
		if !ok || encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(imageLimit) {
			return settings.Request{}, false
		}
		image, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(image) == 0 {
			return settings.Request{}, false
		}
		r.Image = image
	}
	return r, true
}

type MDMSettingsCommandsRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *settings.Service
	ExpectedOrigin string
}

func MountMDMSettingsCommandsRoutes(router chi.Router, config MDMSettingsCommandsRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM Settings commands require browser dependencies and HTTPS origin")
	}
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		return err
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	imageLimit := int(limits.WallpaperImageBytes) // #nosec G115 -- the strict limits reader bounds it to 16 MiB.
	bodyLimit := int64(base64.StdEncoding.EncodedLen(imageLimit)) + int64(browserauth.BrowserAuthOuterIngressBytes)
	handler := func(writer http.ResponseWriter, request *http.Request) {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, err := canonicalid.Read(chi.URLParam(request, "enrolmentId"))
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || uint64(len(key)) < limits.IdempotencyKeyMinimumASCIIBytes || uint64(len(key)) > limits.IdempotencyKeyMaximumASCIIBytes {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		// As with a layer upload, complete the browser session and CSRF
		// preamble before reading any body bytes. Enqueue separately proves
		// the selected action's authority under the mutation locks.
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		fields, ok := readStrictBody(writer, request, mdmSettingsCommandSchema, bodyLimit)
		if !ok {
			return
		}
		r, ok := decodeMDMSettingsRequest(fields, imageLimit)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if !settings.ValidRequest(r) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		result, err := config.Service.Enqueue(request.Context(), session, id, r, key)
		if err != nil {
			switch {
			case errors.Is(err, settings.ErrConfirmation):
				writeFailure(writer, FailureSet{Schema: err, Parameter: "confirmation"})
			case errors.Is(err, settings.ErrInvalid):
				writeFailure(writer, FailureSet{Schema: err})
			case errors.Is(err, settings.ErrForbidden):
				writeFailure(writer, FailureSet{Authorization: err})
			case errors.Is(err, settings.ErrConflict), errors.Is(err, settings.ErrNotFound):
				writeFailure(writer, FailureSet{State: err})
			default:
				writeFailure(writer, FailureSet{Dependency: err})
			}
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, "/api/v1/mdm/enrolments/{enrolmentId}/settings-commands", agentOperation{"", handler})
	return nil
}

// mdmSettingsCommandRequestSchema is the closed request union: one variant per
// Settings item group and per command, each with its exact required fields.
func mdmSettingsCommandRequestSchema(limits adminapi.MDMSettingsLimits) map[string]any {
	variant := func(properties map[string]any) map[string]any {
		required := make([]string, 0, len(properties))
		for _, name := range []string{"command", "item", "enabled", "deviceName", "expectedDeviceId", "timeZone", "image", "screen", "esimServerUrl", "confirmation", "sharedDevice", "userName", "deleteAllUsers", "forceDeletion"} {
			if _, ok := properties[name]; ok {
				required = append(required, name)
			}
		}
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	settingsCommand := map[string]any{"type": "string", "const": settings.CommandSettings}
	deviceName := map[string]any{"type": "string", "minLength": 1, "description": "UTF-8, no leading or trailing space or control character", "x-maxUtf8Bytes": limits.DeviceNameUTF8Bytes}
	return map[string]any{"oneOf": []any{
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "enum": []string{settings.ItemDataRoaming, settings.ItemPersonalHotspot, settings.ItemBluetooth, settings.ItemAppAnalytics, settings.ItemDiagnosticSubmission}}, "enabled": map[string]any{"type": "boolean"}}),
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "const": settings.ItemDeviceName}, "deviceName": deviceName}),
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "const": settings.ItemTimeZone}, "timeZone": map[string]any{"type": "string", "minLength": 1, "maxLength": limits.TimeZoneASCIIBytes, "description": "IANA time zone database name"}}),
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "const": settings.ItemWallpaper}, "image": map[string]any{"type": "string", "contentEncoding": "base64", "contentMediaType": "image/png or image/jpeg", "minLength": 1, "maxLength": base64.StdEncoding.EncodedLen(int(limits.WallpaperImageBytes)), "description": "Standard base64 of a PNG or JPEG image"}, "screen": map[string]any{"type": "string", "enum": []string{"lock", "home", "both"}}}), // #nosec G115 -- the strict limits reader bounds it to 16 MiB.
		variant(map[string]any{"command": map[string]any{"type": "string", "const": settings.CommandRefreshCellularPlans}, "esimServerUrl": map[string]any{"type": "string", "format": "uri", "pattern": "^https://", "maxLength": limits.ESIMServerURLASCIIBytes, "description": "Absolute canonical HTTPS carrier eSIM server URL with a host and no credentials or fragment"}}),
		variant(map[string]any{"command": map[string]any{"type": "string", "const": settings.CommandClearRestrictionsPassword}, "confirmation": map[string]any{"type": "string", "maxLength": limits.ConfirmationASCIIBytes, "description": "Exactly 'CLEAR RESTRICTIONS PASSWORD <enrolmentId>'"}}),
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "const": settings.ItemSharedDeviceConfiguration}, "sharedDevice": mdmSharedDeviceOpenAPISchema(limits)}),
		variant(map[string]any{"command": map[string]any{"type": "string", "const": settings.CommandLogOutUser}}),
		variant(map[string]any{"command": map[string]any{"type": "string", "const": settings.CommandDeleteUser}, "userName": map[string]any{"type": "string", "minLength": 1, "x-maxUtf8Bytes": limits.UserNameUTF8Bytes, "description": "The Managed Apple Account the device lists in UserList"}, "forceDeletion": map[string]any{"type": "boolean", "description": "Delete even when the user has data still waiting to sync"}}),
		variant(map[string]any{"command": map[string]any{"type": "string", "const": settings.CommandDeleteUser}, "deleteAllUsers": map[string]any{"type": "boolean", "const": true}, "forceDeletion": map[string]any{"type": "boolean", "description": "Delete even users with data still waiting to sync; without it the device keeps them and reports an error"}}),
		variant(map[string]any{"command": settingsCommand, "item": map[string]any{"type": "string", "const": settings.ItemDeviceName}, "deviceName": deviceName, "expectedDeviceId": map[string]any{"type": "string", "format": "uuid", "description": "For a rename from an endpoint record, require this active Mac endpoint's sole verified association to the exact enrolment."}}),
	}}
}

// mdmSharedDeviceOpenAPISchema documents the SharedDeviceConfiguration object
// with the bounds the producer applies from the limits file.
func mdmSharedDeviceOpenAPISchema(limits adminapi.MDMSettingsLimits) map[string]any {
	// A value that Apple lets 0 switch off takes 0 or a value from its
	// nonzero minimum; x-minimumNonZero carries that minimum.
	integer := func(minimum uint64, zero bool, description string) map[string]any {
		schema := map[string]any{"type": "integer", "minimum": minimum, "maximum": limits.SharedDeviceIntegerMaximum, "description": description}
		if zero {
			schema["minimum"], schema["x-minimumNonZero"] = uint64(0), minimum
		}
		return schema
	}
	return map[string]any{"type": "object", "additionalProperties": false, "minProperties": 1, "properties": map[string]any{
		"authenticatedTemporarySession": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"enabled"},
			"description": "Configure Authenticated Guest Mode on Shared iPad (iPadOS 27.3 or later)",
			"properties": map[string]any{
				"enabled": map[string]any{"type": "boolean"},
				"useManagedAccountPasswordAsDevicePasscode": map[string]any{"type": "boolean", "description": "Use the Managed Apple Account password as the device passcode. Requires native authentication."},
			},
		},
		"quotaSizeMegabytes":                  integer(1, false, "Storage quota for each user, in megabytes"),
		"residentUsers":                       integer(1, false, "Expected number of users; the device caps it at what it supports"),
		"userSessionTimeoutSeconds":           integer(limits.SharedDeviceSessionTimeoutMinimumSeconds, true, "Sign a user out after this many idle seconds; 0 removes the timeout (iPadOS 14.5 or later)"),
		"temporarySessionTimeoutSeconds":      integer(limits.SharedDeviceSessionTimeoutMinimumSeconds, true, "End a temporary session after this many idle seconds; 0 removes the timeout (iPadOS 14.5 or later)"),
		"temporarySessionOnly":                map[string]any{"type": "boolean", "description": "Offer only temporary sessions (iPadOS 14.5 or later)"},
		"managedAppleAccountDomains":          map[string]any{"type": "array", "minItems": 1, "maxItems": limits.ManagedAppleAccountDomainCount, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "hostname", "maxLength": limits.ManagedAppleAccountDomainASCIIBytes}, "description": "Domains the sign-in screen offers to complete a Managed Apple Account (iPadOS 16 or later)"},
		"onlineAuthenticationGracePeriodDays": integer(1, true, "Days a returning user may sign in with only the local passcode (iPadOS 16 or later); 0 requires online authentication every time"),
		"skipLanguageAndLocaleSetup":          map[string]any{"type": "boolean", "description": "Use the device language and region for new users (iPadOS 16.2 or later)"},
		"passcodeLockGracePeriodSeconds":      map[string]any{"type": "integer", "minimum": uint64(0), "maximum": limits.SharedDevicePasscodeGracePeriodMaximumSeconds, "description": "Seconds before a locked screen needs the passcode (iPadOS 17 or later); the device rounds down to 0, 60, 300, 900, 3600 or 14400"},
		"autoLockTimeSeconds":                 integer(limits.SharedDeviceAutoLockMinimumSeconds, false, "Seconds of idle time before the device sleeps (iPadOS 17 or later)"),
	}}
}

func addMDMSettingsCommandsOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		return
	}
	paths["/api/v1/mdm/enrolments/{enrolmentId}/settings-commands"] = map[string]any{"post": map[string]any{
		"summary":     "Queue a one-time Settings item or device command",
		"description": "Composed whenever Apple MDM is. On a signed-in OIDC session, Apple Settings items for iPhone and iPad require mdm.remote-operations. Mac, Apple TV and Apple Vision DeviceName and the stand-alone commands retain routine Owner or Admin authority. Authority is checked before target locks and rechecked after waits, on replay and before commit. Requires a persisted device-channel target outside User Enrollment and the generated Apple support of every key sent. Only DeviceName is available on Mac, Apple TV and Apple Vision. A Mac receives HostName too when the name forms a supported DNS label. Settings items need the issued AllowSettings right; DataRoaming and PersonalHotspot also need AllowQueryNetworkInformation. On iPhone and iPad, DeviceName, TimeZone (iOS 14 or later), Wallpaper and Bluetooth need supervision. AppAnalytics shares app analytics with developers, and DiagnosticSubmission sends diagnostics to Apple; both items are available only on a supervised Shared iPad's device channel. DataRoaming affects the primary SIM; enabling it also enables voice roaming; users may change these settings later. RefreshCellularPlans sends the carrier eSIM server URL as given and needs no access right. ClearRestrictionsPassword needs a supervised device that is not a Shared iPad and the typed confirmation; in iOS 12.2 and later it disables Screen Time when its settings are shared through iCloud and otherwise clears only the passcode. On a Shared iPad (an iPad whose current DeviceInformation answer reported IsMultiUser), the SharedDeviceConfiguration Settings item sets the storage quota, expected users, session timeouts, temporary sessions, sign-in domains, online authentication grace period, language setup and passcode policy; each key is optional, sends only when set and needs the iPadOS version Apple names for it. LogOutUser signs out the current user; MDM commands then pause for up to 2 minutes. DeleteUser removes one user named as the device lists it, or every user; without forceDeletion the device keeps a user with data still to sync and reports an error. LogOutUser and DeleteUser are stand-alone commands with routine Owner or Admin authority. 202 means durable queued intent, not execution, hardware support or sustained enforcement. Receipt and audit name the command and, for Settings, the item, and never a value, image or URL. Same actor/key replay requires current eligible target and authority; a changed request conflicts. No automatic retry, readback, cancellation or push-delivery claim.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []any{
			map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinimumASCIIBytes, "maxLength": limits.IdempotencyKeyMaximumASCIIBytes}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"},
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}, "description": "Must exactly equal the configured canonical origin"},
			map[string]any{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			map[string]any{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			map[string]any{"name": "Content-Type", "in": "header", "required": true, "schema": map[string]any{"const": "application/json"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": mdmSettingsCommandRequestSchema(limits)}}},
		"responses":   map[string]any{"202": map[string]any{"description": "Queued receipt: enrolmentId, commandUuid, command, item (null unless command is Settings), state, requestedAt"}, "400": map[string]any{"description": "Malformed request, confirmation mismatch (parameter confirmation), unsupported target or missing issued right"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "403": map[string]any{"description": "Settings action authority required"}, "409": map[string]any{"description": "Absent/inactive target, missing issued-rights provenance or replay conflict"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
