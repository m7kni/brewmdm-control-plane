package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

//go:embed posture-limits.v1.json
var postureLimitsJSON []byte

// PostureLimits are the device posture bounds. A fact older than FactMaxAge
// is stale; a device unseen for longer than OfflineNonCompliant is
// non-compliant whatever its last facts said; an owner exception may run for
// at most ExceptionMaximum from the moment it is granted.
type PostureLimits struct {
	FactMaxAge          time.Duration
	OfflineNonCompliant time.Duration
	// The shipped default of each period above may be edited within its own
	// bounds, and never so that the evidence age exceeds the offline deadline.
	FactMaxAgeMinimum          time.Duration
	FactMaxAgeMaximum          time.Duration
	OfflineNonCompliantMinimum time.Duration
	OfflineNonCompliantMaximum time.Duration
	ExceptionMaximum           time.Duration
	// FleetDevices bounds one page of the fleet posture read, and how many
	// devices a read of the whole fleet evaluates at a time.
	FleetDevices uint64
	// ExceptionHistory bounds the exceptions one device read lists, newest first.
	ExceptionHistory uint64
	OperationTimeout time.Duration
	// NotificationSweep is how often the server re-evaluates every device to
	// find verdicts that changed to non-compliant. A transition is notified at
	// most this long after the facts that cause it are stored.
	NotificationSweep time.Duration
	// IOSUpdateDelayMaximumDays bounds the Owner's iOS and iPadOS update
	// delay: 0 through this value, in whole days.
	IOSUpdateDelayMaximumDays uint64
	// MacOSUpdateDelayMaximumDays bounds the Owner's macOS update delay: 0
	// through this value, in whole days.
	MacOSUpdateDelayMaximumDays uint64
	// CatalogueMaxAge is the oldest accepted software update catalogue
	// snapshot an iOS OS currency verdict may be judged against. A poller that
	// stalled leaves a catalogue that no longer lists the newest releases, so
	// an older snapshot is no reference at all.
	CatalogueMaxAge time.Duration
	// CheckPolicyNameMaxChars bounds a compliance check policy's name, in
	// characters. CheckPolicyChecks and CheckPolicyGroups bound the checks and
	// the groups one policy names. CheckPolicies bounds the live policies: a
	// creation past it is refused, so the policy list is never silently cut.
	// CheckPolicyRetiredListed bounds the retired policies the list also shows
	// (newest first) and CheckPolicyHistory the revisions one read lists.
	CheckPolicyNameMaxChars  uint64
	CheckPolicyChecks        uint64
	CheckPolicyGroups        uint64
	CheckPolicies            uint64
	CheckPolicyRetiredListed uint64
	CheckPolicyHistory       uint64
	// CheckPolicyOSVersionMaxChars bounds each configured OS version.
	CheckPolicyOSVersionMaxChars uint64
	// CheckPolicyGraceMaximumDays bounds a check policy's grace in whole days.
	CheckPolicyGraceMaximumDays uint64
	// CheckPolicyRestrictedBundleIDs and CheckPolicyBundleIDMaxChars bound the authored list.
	CheckPolicyRestrictedBundleIDs uint64
	CheckPolicyBundleIDMaxChars    uint64
}

type postureLimitsDocument struct {
	FormatVersion              uint64 `json:"formatVersion"`
	FactMaxAgeSeconds          uint64 `json:"factMaxAgeSeconds"`
	OfflineNonCompliantSeconds uint64 `json:"offlineNonCompliantSeconds"`

	FactMaxAgeMinimumSeconds          uint64 `json:"factMaxAgeMinimumSeconds"`
	FactMaxAgeMaximumSeconds          uint64 `json:"factMaxAgeMaximumSeconds"`
	OfflineNonCompliantMinimumSeconds uint64 `json:"offlineNonCompliantMinimumSeconds"`
	OfflineNonCompliantMaximumSeconds uint64 `json:"offlineNonCompliantMaximumSeconds"`

	ExceptionMaximumSeconds     uint64 `json:"exceptionMaximumSeconds"`
	FleetDevices                uint64 `json:"fleetDevices"`
	ExceptionHistory            uint64 `json:"exceptionHistory"`
	OperationTimeoutSeconds     uint64 `json:"operationTimeoutSeconds"`
	NotificationSweepSeconds    uint64 `json:"notificationSweepSeconds"`
	IOSUpdateDelayMaximumDays   uint64 `json:"iosUpdateDelayMaximumDays"`
	MacOSUpdateDelayMaximumDays uint64 `json:"macosUpdateDelayMaximumDays"`
	CatalogueMaxAgeSeconds      uint64 `json:"catalogueMaxAgeSeconds"`
	CheckPolicyNameMaxChars     uint64 `json:"checkPolicyNameMaxChars"`
	CheckPolicyChecks           uint64 `json:"checkPolicyChecks"`
	CheckPolicyGroups           uint64 `json:"checkPolicyGroups"`
	CheckPolicies               uint64 `json:"checkPolicies"`
	CheckPolicyRetiredListed    uint64 `json:"checkPolicyRetiredListed"`
	CheckPolicyHistory          uint64 `json:"checkPolicyHistory"`

	CheckPolicyOSVersionMaxChars   uint64 `json:"checkPolicyOSVersionMaxChars"`
	CheckPolicyGraceMaximumDays    uint64 `json:"checkPolicyGraceMaximumDays"`
	CheckPolicyRestrictedBundleIDs uint64 `json:"checkPolicyRestrictedBundleIds"`
	CheckPolicyBundleIDMaxChars    uint64 `json:"checkPolicyBundleIdMaxChars"`
}

func PostureLimitsV1() (PostureLimits, error) { return parsePostureLimits(postureLimitsJSON) }

func parsePostureLimits(raw []byte) (PostureLimits, error) {
	invalid := errors.New("invalid posture limits")
	if duplicateJSONKeys(raw) {
		return PostureLimits{}, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document postureLimitsDocument
	if decoder.Decode(&document) != nil {
		return PostureLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return PostureLimits{}, invalid
	}
	if document.FormatVersion != 1 || document.FleetDevices == 0 || document.FleetDevices >= uint64(math.MaxInt32) ||
		document.ExceptionHistory == 0 || document.ExceptionHistory >= uint64(math.MaxInt32) ||
		document.IOSUpdateDelayMaximumDays == 0 || document.IOSUpdateDelayMaximumDays >= uint64(math.MaxInt32) ||
		document.MacOSUpdateDelayMaximumDays == 0 || document.MacOSUpdateDelayMaximumDays >= uint64(math.MaxInt32) {
		return PostureLimits{}, invalid
	}
	for _, count := range []uint64{document.CheckPolicyNameMaxChars, document.CheckPolicyChecks, document.CheckPolicyGroups, document.CheckPolicies, document.CheckPolicyRetiredListed, document.CheckPolicyHistory, document.CheckPolicyOSVersionMaxChars, document.CheckPolicyGraceMaximumDays, document.CheckPolicyRestrictedBundleIDs, document.CheckPolicyBundleIDMaxChars} {
		if count == 0 || count >= uint64(math.MaxInt32) {
			return PostureLimits{}, invalid
		}
	}
	seconds := []uint64{document.FactMaxAgeSeconds, document.OfflineNonCompliantSeconds, document.ExceptionMaximumSeconds, document.OperationTimeoutSeconds, document.NotificationSweepSeconds, document.CatalogueMaxAgeSeconds,
		document.FactMaxAgeMinimumSeconds, document.FactMaxAgeMaximumSeconds, document.OfflineNonCompliantMinimumSeconds, document.OfflineNonCompliantMaximumSeconds}
	for _, value := range seconds {
		if value == 0 || value > uint64(math.MaxInt64)/uint64(time.Second) {
			return PostureLimits{}, invalid
		}
	}
	// A catalogue snapshot is polled daily, so a bound below a day would refuse
	// a healthy one.
	if document.CatalogueMaxAgeSeconds < 24*60*60 {
		return PostureLimits{}, invalid
	}
	// A device cannot be offline-non-compliant before its facts are stale.
	if document.OfflineNonCompliantSeconds < document.FactMaxAgeSeconds {
		return PostureLimits{}, invalid
	}
	// Each default is inside its own bounds, and the same order holds between
	// the bounds, so every allowed value of one period has an allowed partner.
	if document.FactMaxAgeSeconds < document.FactMaxAgeMinimumSeconds || document.FactMaxAgeSeconds > document.FactMaxAgeMaximumSeconds ||
		document.OfflineNonCompliantSeconds < document.OfflineNonCompliantMinimumSeconds || document.OfflineNonCompliantSeconds > document.OfflineNonCompliantMaximumSeconds ||
		document.OfflineNonCompliantMinimumSeconds < document.FactMaxAgeMinimumSeconds || document.OfflineNonCompliantMaximumSeconds < document.FactMaxAgeMaximumSeconds {
		return PostureLimits{}, invalid
	}
	return PostureLimits{
		FactMaxAge:                  time.Duration(document.FactMaxAgeSeconds) * time.Second,                 // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		OfflineNonCompliant:         time.Duration(document.OfflineNonCompliantSeconds) * time.Second,        // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		FactMaxAgeMinimum:           time.Duration(document.FactMaxAgeMinimumSeconds) * time.Second,          // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		FactMaxAgeMaximum:           time.Duration(document.FactMaxAgeMaximumSeconds) * time.Second,          // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		OfflineNonCompliantMinimum:  time.Duration(document.OfflineNonCompliantMinimumSeconds) * time.Second, // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		OfflineNonCompliantMaximum:  time.Duration(document.OfflineNonCompliantMaximumSeconds) * time.Second, // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		ExceptionMaximum:            time.Duration(document.ExceptionMaximumSeconds) * time.Second,           // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		FleetDevices:                document.FleetDevices,
		ExceptionHistory:            document.ExceptionHistory,
		OperationTimeout:            time.Duration(document.OperationTimeoutSeconds) * time.Second,  // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		NotificationSweep:           time.Duration(document.NotificationSweepSeconds) * time.Second, // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		IOSUpdateDelayMaximumDays:   document.IOSUpdateDelayMaximumDays,
		MacOSUpdateDelayMaximumDays: document.MacOSUpdateDelayMaximumDays,
		CatalogueMaxAge:             time.Duration(document.CatalogueMaxAgeSeconds) * time.Second, // #nosec G115 -- each is checked above to fit time.Duration in seconds.
		CheckPolicyNameMaxChars:     document.CheckPolicyNameMaxChars,
		CheckPolicyChecks:           document.CheckPolicyChecks,
		CheckPolicyGroups:           document.CheckPolicyGroups,
		CheckPolicies:               document.CheckPolicies,
		CheckPolicyRetiredListed:    document.CheckPolicyRetiredListed,
		CheckPolicyHistory:          document.CheckPolicyHistory,

		CheckPolicyOSVersionMaxChars:   document.CheckPolicyOSVersionMaxChars,
		CheckPolicyGraceMaximumDays:    document.CheckPolicyGraceMaximumDays,
		CheckPolicyRestrictedBundleIDs: document.CheckPolicyRestrictedBundleIDs,
		CheckPolicyBundleIDMaxChars:    document.CheckPolicyBundleIDMaxChars,
	}, nil
}

// duplicateJSONKeys reports a repeated top-level key, which encoding/json
// would otherwise resolve silently to the last value.
func duplicateJSONKeys(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return true
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return true
		}
		seen[key] = true
		var skip json.RawMessage
		if decoder.Decode(&skip) != nil {
			return true
		}
	}
	return false
}
