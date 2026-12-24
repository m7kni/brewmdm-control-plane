package declarative

import (
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// statusSubscriptionExclusions names the status items of the pinned Apple
// schema that no enrolment is ever subscribed to, each with its reason.
// Everything else Apple's schema makes available on a subscribed platform is
// subscribed: the owner's inventory decision is to collect everything Apple
// exposes, so each platform's list is derived from the generated table, never
// hand-listed. Whether a particular target may report an item (OS floor,
// enrolment type, supervision, Shared iPad) stays the generated support table's
// verdict in BuildStatusSubscriptionPayload.
// #nosec G101 -- keys are Apple status item names and values are reasons; no credential value is held.
var statusSubscriptionExclusions = map[string]string{
	// Not a status item: Apple's schema files it with the status items, but it
	// is the error envelope a report carries for a failed item.
	"status-reason": "error envelope, not a subscribable status item",
	// The protocol channel reports these itself (client capabilities carry an
	// implicit subscription; processed declarations are the channel's own
	// status), and the engine already reads them outside the typed facts.
	"management.client-capabilities": "implicitly subscribed protocol channel item",
	"management.declarations":        "protocol channel item the engine reads as declaration status",
	// Credential material: secrets never go in stored evidence. The push token
	// and push magic are already held under push custody from TokenUpdate.
	"mdm.push-magic":                   "push credential, held only under push custody",
	"mdm.push-token":                   "push credential, held only under push custody",
	"enhanced-logging.applecare-token": "AppleCare upload token is credential material",
}

// statusCredentialItems are the exclusions that carry credential material. A
// report that includes one is projected without it.
var statusCredentialItems = map[string]struct{}{
	"mdm.push-magic":                   {},
	"mdm.push-token":                   {},
	"enhanced-logging.applecare-token": {},
}

// statusSubscriptionTestPrefix marks Apple's protocol test items
// (test.string-value and the rest), which report nothing about a device.
const statusSubscriptionTestPrefix = "test."

// statusSubscriptionRegistry is every status item the pinned Apple schema makes
// available on macOS (a macOS support entry that is introduced and not
// removed), minus the named exclusions and Apple's test items. Regenerating the
// schema widens it with no edit here.
var statusSubscriptionRegistry = generatedStatusSubscriptionRegistry(schema.Items, "macOS")

// iosStatusSubscriptionRegistry is the same derivation for iOS.
var iosStatusSubscriptionRegistry = generatedStatusSubscriptionRegistry(schema.Items, "iOS")

// tvosStatusSubscriptionRegistry, watchosStatusSubscriptionRegistry and
// visionosStatusSubscriptionRegistry are the same derivation for Apple TV,
// Apple Watch and Apple Vision. Enrolment type, supervision and OS floors stay
// the generated table's verdict: an Apple Watch is subscribed only while
// supervised, and a personally owned Apple Vision never reports its identifiers.
var (
	tvosStatusSubscriptionRegistry     = generatedStatusSubscriptionRegistry(schema.Items, "tvOS")
	watchosStatusSubscriptionRegistry  = generatedStatusSubscriptionRegistry(schema.Items, "watchOS")
	visionosStatusSubscriptionRegistry = generatedStatusSubscriptionRegistry(schema.Items, "visionOS")
)

func generatedStatusSubscriptionRegistry(items []schema.Item, operatingSystem string) []string {
	names := []string{}
	for _, item := range items {
		if item.Family != schema.FamilyStatusItem || item.Path != "" || !statusItemAvailable(item.Support, operatingSystem) {
			continue
		}
		if _, excluded := statusSubscriptionExclusions[item.Name]; excluded || strings.HasPrefix(item.Name, statusSubscriptionTestPrefix) {
			continue
		}
		names = append(names, item.Name)
	}
	return uniqueSorted(names)
}

func statusItemAvailable(support []schema.Support, operatingSystem string) bool {
	for _, entry := range support {
		if entry.OS != operatingSystem {
			continue
		}
		return entry.Introduced != "" && entry.Introduced != "n/a" && (entry.Removed == "" || entry.Removed == "n/a")
	}
	return false
}
