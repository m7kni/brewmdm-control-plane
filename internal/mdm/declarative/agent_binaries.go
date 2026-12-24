package declarative

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const appSettingsType = "com.apple.configuration.app.settings"

// agentTeamID is the Developer ID team that signs every BrewMDM macOS
// executable. It is public: each signature and the agent's privacy profiles
// carry it. The builder names it too (AgentBinariesNote.tsx).
const agentTeamID = "YU65KTP3N8"

// appleTeamID is the only value with a wildcard character that Apple documents:
// Apple binaries with no team.
const appleTeamID = "*APPLE*"

// agentSigningNamespaces hold the signing identifiers of the agent, its daemon,
// its helpers, its command-line tool and the companion app, for the production
// and the test build. A component added later is inside them too.
var agentSigningNamespaces = [...]string{"app.brewmdm", "uk.brewmdm"}

// withAgentBinaries returns the app.settings payload with BrewMDM's own team in
// its allow list. It adds nothing without an allow list: AllowedBinaries is what
// makes a policy an allow list, so adding one to a deny-only policy would stop
// every other binary.
//
// The rule is the team alone, and the same in every policy, for two reasons: a
// component that a later agent release adds stays allowed, and the device
// intersects the allow lists of all its policies, so only a rule they share
// survives. Any other payload, one that is not valid JSON included, is returned
// as it is for validation to judge.
func withAgentBinaries(declarationType string, raw []byte) []byte {
	if declarationType != appSettingsType {
		return raw
	}
	payload, err := decodeDeclarationPayload(raw)
	if err != nil {
		return raw
	}
	allowed, _ := payload["Allowed"].(map[string]any)
	rules, listed := allowed["AllowedBinaries"].([]any)
	if !listed || allowsAgent(rules) {
		return raw
	}
	rules = append(rules, map[string]any{"TeamID": agentTeamID})
	allowed["AllowedBinaries"] = rules
	encoded, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return encoded
}

func allowsAgent(rules []any) bool {
	for _, item := range rules {
		rule, _ := item.(map[string]any)
		if len(rule) == 1 && rule["TeamID"] == agentTeamID {
			return true
		}
	}
	return false
}

// validateAppSettings judges an app.settings payload by Apple's schema and then
// by whether the agent can still run under it.
func validateAppSettings(payload map[string]any, target schema.Target) error {
	if err := schema.ValidateAppSettings(payload, target); err != nil {
		return err
	}
	return refuseAgentBinaries(payload)
}

// refuseAgentBinaries refuses a policy that could stop the agent: an allow list
// without its rule, which only a policy stored before the rule existed has, or a
// deny rule that could match one of its executables. A denied binary stays
// denied whatever the allow list says, so the allow rule does not undo a deny.
func refuseAgentBinaries(payload map[string]any) error {
	allowed, _ := payload["Allowed"].(map[string]any)
	if rules, listed := allowed["AllowedBinaries"].([]any); listed && !allowsAgent(rules) {
		return &schema.PayloadError{Path: "Allowed.AllowedBinaries", KeyPath: "Allowed.AllowedBinaries", Reason: schema.PayloadAgentNotAllowed}
	}
	denied, _ := allowed["DeniedBinaries"].([]any)
	for index, item := range denied {
		rule, _ := item.(map[string]any)
		if key, reason := agentDenial(rule); key != "" {
			return &schema.PayloadError{
				Path:    "Allowed.DeniedBinaries.BinaryIdentifier." + key,
				KeyPath: "Allowed.DeniedBinaries." + strconv.Itoa(index) + "." + key,
				Reason:  reason,
			}
		}
	}
	return nil
}

// agentDenial names the key of a deny rule that could match the agent, and why
// the rule is refused, or nothing. A binary matches only when every identifier
// in the rule does, so an exact team or signing identifier that is not BrewMDM's
// proves the rule harmless. Nothing else does: the server does not know the code
// directory hash of every agent build, Apple does not say how a path prefix
// treats symbolic links, and it documents no wildcard but appleTeamID, so a hash,
// a path, a signing state or another value with a * never exempts a rule.
// Case and surrounding space are ignored, which can only refuse more.
func agentDenial(rule map[string]any) (key, reason string) {
	team, hasTeam := rule["TeamID"].(string)
	signing, hasSigning := rule["SigningID"].(string)
	_, hasHash := rule["CDHash"]
	switch {
	case hasTeam && otherTeam(team), hasSigning && otherSigningID(signing):
		return "", ""
	case hasSigning && agentSigningID(signing):
		return "SigningID", schema.PayloadAgentDenied
	case hasTeam && agentTeam(team):
		return "TeamID", schema.PayloadAgentDenied
	case hasSigning:
		return "SigningID", schema.PayloadAgentIdentity
	case hasTeam:
		return "TeamID", schema.PayloadAgentIdentity
	case hasHash:
		return "CDHash", schema.PayloadAgentIdentity
	}
	return "", "" // No identifier Apple asks for: the schema refuses the rule.
}

func agentTeam(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), agentTeamID)
}

// otherTeam and otherSigningID report whether a value certainly is not BrewMDM's.
func otherTeam(value string) bool {
	return value == appleTeamID || !strings.Contains(value, "*") && !agentTeam(value)
}

func otherSigningID(value string) bool {
	return !strings.Contains(value, "*") && !agentSigningID(value)
}

func agentSigningID(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, namespace := range agentSigningNamespaces {
		if value == namespace || strings.HasPrefix(value, namespace+".") {
			return true
		}
	}
	return false
}
