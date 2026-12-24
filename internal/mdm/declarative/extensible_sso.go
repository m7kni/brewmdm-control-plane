package declarative

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const extensibleSSOType = "com.apple.configuration.extensible-sso"

type ssoField struct {
	Path      string   `json:"path"`
	WireKey   string   `json:"wireKey"`
	ValueType string   `json:"valueType"`
	Required  bool     `json:"required"`
	Minimum   string   `json:"minimum"`
	Maximum   string   `json:"maximum"`
	Range     []string `json:"range"`
}

// Both the browser and this validator consume the same pinned descriptor. Array
// children describe scalar elements, not an extra dictionary on the JSON wire.
var ssoFields = sync.OnceValues(func() ([]ssoField, error) {
	var descriptor struct {
		Fields []ssoField `json:"fields"`
	}
	if err := json.Unmarshal(schema.GeneratedExtensibleSSOEditorDescriptor, &descriptor); err != nil {
		return nil, err
	}
	if len(descriptor.Fields) == 0 {
		return nil, fmt.Errorf("extensible SSO descriptor has no fields")
	}
	return descriptor.Fields, nil
})

func validateExtensibleSSO(payload map[string]any, target schema.Target) error {
	fields, err := ssoFields()
	if err != nil {
		return err
	}
	if err := validateSSOObject(fields, payload, "", target); err != nil {
		return err
	}
	// These conditional requirements and URL constraints are documented in the
	// pinned schema's prose, rather than in its presence/rangelist metadata.
	requiredArray := "Hosts"
	if payload["Type"] == "Redirect" {
		requiredArray = "URLs"
	}
	if values, _ := payload[requiredArray].([]any); len(values) == 0 {
		return fmt.Errorf("%s is required for this SSO type", requiredArray)
	}
	if urls, ok := payload["URLs"].([]any); ok {
		for _, value := range urls {
			text, _ := value.(string)
			parsed, err := url.Parse(text)
			if err != nil || parsed.Hostname() == "" || (!strings.EqualFold(parsed.Scheme, "https") && !strings.EqualFold(parsed.Scheme, "http")) || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(text, "#") {
				return fmt.Errorf("URLs must be HTTP or HTTPS prefixes without credentials, query parameters or fragments")
			}
		}
	}
	return validatePlatformSSORequirements(payload, target)
}

// Apple's 27.3 declaration describes these combinations in prose. Shared
// device keys are configured on the system channel only.
func validatePlatformSSORequirements(payload map[string]any, target schema.Target) error {
	if target.OS != "macOS" || target.Scope != "system" || !schema.Apple27_3OrLater(target) {
		return nil
	}
	platform, _ := payload["PlatformSSO"].(map[string]any)
	creation, _ := platform["UserCreation"].(map[string]any)
	authorization, _ := platform["Authorization"].(map[string]any)
	methods, _ := creation["NewUserAuthenticationMethods"].([]any)
	method, _ := platform["AuthenticationMethod"].(string)
	needsShared := method == "OpenID" || slices.Contains(methods, any("OpenID")) ||
		creation["EnableRegistrationDuringSetup"] == true || creation["NewUserAuthorizationMode"] == "Temporary" ||
		creation["EnableAtLogin"] == true || authorization["EnableIdentityProviderAccounts"] == true
	policies, _ := platform["Policies"].(map[string]any)
	for _, name := range []string{"FileVault", "Login", "Unlock"} {
		values, _ := policies[name].([]any)
		for _, value := range values {
			switch value {
			case "RequireTouchID", "RequireTouchIDOrWatch":
				needsShared = true
			case "AllowOpenIDForTouchIDFallback":
			default:
				continue
			}
			if method != "Password" && method != "UserSecureEnclaveKey" {
				return fmt.Errorf("PlatformSSO.Policies.%s requires Password or UserSecureEnclaveKey for Touch ID", name)
			}
		}
	}
	if needsShared && platform["UseSharedDeviceKeys"] != true {
		return fmt.Errorf("PlatformSSO.UseSharedDeviceKeys must be true for the selected Platform SSO options")
	}
	return nil
}

// The target mutation scope serialises writes across all channels of this
// Mac. Editing the assigned configuration itself remains possible.
func validateSinglePlatformSSO(ctx context.Context, tx pgx.Tx, enrolmentID pgtype.UUID, target schema.Target, kind, identifier string, payload map[string]any) error {
	if kind != extensibleSSOType || payload["PlatformSSO"] == nil || target.OS != "macOS" || !schema.Apple27_3OrLater(target) {
		return nil
	}
	winner, err := devicePlatformSSO(ctx, mdmdb.New(tx), enrolmentID)
	if err != nil {
		return err
	}
	if winner.Identifier != "" && winner.Identifier != identifier {
		return fmt.Errorf("%w: only one PlatformSSO configuration is allowed per device", errDeclarationValidation)
	}
	return nil
}

// devicePlatformSSO uses manifest order across all enabled channels of the
// Mac. The same declaration on two channels goes to the system channel first.
// Preserve the assignment conflict even before a device advertises support,
// but never let an unservable assignment displace one that can be delivered.
func devicePlatformSSO(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (mdmdb.ListMDMDevicePlatformSSORow, error) {
	var first mdmdb.ListMDMDevicePlatformSSORow
	candidates, err := queries.ListMDMDevicePlatformSSO(ctx, enrolmentID)
	if err != nil {
		return first, err
	}
	channels := make(map[pgtype.UUID]eligibility)
	for _, candidate := range candidates {
		channel := candidate.EnrolmentID
		basis, ok := channels[channel]
		if !ok {
			basis.target, err = validationtarget.Read(ctx, queries, uuid.UUID(channel.Bytes))
			if err != nil {
				return first, err
			}
			raw, err := queries.GetMDMEnrolmentDeclarativeCapabilities(ctx, channel)
			if err != nil {
				return first, err
			}
			basis.capabilities = ParseClientCapabilities(raw)
			channels[channel] = basis
		}
		row := mdmdb.GetMDMDeclarativeManifestRow{
			DeclarationClass: "configuration", DeclarationType: extensibleSSOType,
			Identifier: candidate.Identifier, Payload: candidate.Payload, ServerToken: candidate.ServerToken,
		}
		eligible, err := manifestRows([]mdmdb.GetMDMDeclarativeManifestRow{row}, func(string, string) bool { return true }, basis.target)
		if err != nil {
			return first, err
		}
		if len(eligible) == 0 {
			continue
		}
		if first.Identifier == "" {
			first = candidate
		}
		if basis.capabilities.Known {
			if basis.capabilities.Permits(row.DeclarationClass, row.DeclarationType) {
				return candidate, nil
			}
			continue
		}
		listed, err := storedManifestLists(ctx, queries, channel, row)
		if err != nil {
			return first, err
		}
		if listed {
			return candidate, nil
		}
	}
	return first, nil
}

// judgeAssigned also checks the other channels when this channel has a
// locally eligible Platform SSO configuration. The per-channel filter has
// already reduced the list to at most one such configuration.
func (basis eligibility) judgeAssigned(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, rows []mdmdb.GetMDMDeclarativeManifestRow) ([]mdmdb.GetMDMDeclarativeManifestRow, error) {
	eligible, err := basis.judge(rows)
	if err != nil || basis.target.OS != "macOS" || !schema.Apple27_3OrLater(basis.target) {
		return eligible, err
	}
	for _, row := range eligible {
		if row.DeclarationType != extensibleSSOType {
			continue
		}
		payload, _ := decodeDeclarationPayload(row.Payload)
		if payload["PlatformSSO"] == nil {
			continue
		}
		winner, err := devicePlatformSSO(ctx, queries, enrolmentID)
		if err != nil {
			return nil, err
		}
		if winner.EnrolmentID == enrolmentID && winner.Identifier == row.Identifier {
			break
		}
		withheld := map[string]bool{row.Identifier: true}
		return slices.DeleteFunc(eligible, func(item mdmdb.GetMDMDeclarativeManifestRow) bool {
			return item.Identifier == row.Identifier || item.DeclarationType == "com.apple.activation.simple" && referencesWithheldConfiguration(item.Payload, withheld)
		}), nil
	}
	return eligible, nil
}

func ssoChildren(fields []ssoField, path string) []ssoField {
	prefix := ""
	if path != "" {
		prefix = path + "."
	}
	var children []ssoField
	for _, field := range fields {
		if strings.HasPrefix(field.Path, prefix) && !strings.Contains(strings.TrimPrefix(field.Path, prefix), ".") {
			children = append(children, field)
		}
	}
	return children
}

func validateSSOObject(fields []ssoField, object map[string]any, path string, target schema.Target) error {
	children := ssoChildren(fields, path)
	for _, field := range children {
		if _, exists := object[field.WireKey]; field.Required && field.WireKey != "ANY" && !exists {
			return fmt.Errorf("%s is required", field.Path)
		}
	}
	for key, value := range object {
		index := slices.IndexFunc(children, func(field ssoField) bool { return field.WireKey == key })
		if index < 0 {
			index = slices.IndexFunc(children, func(field ssoField) bool { return field.WireKey == "ANY" })
		}
		if index < 0 {
			return fmt.Errorf("unknown extensible SSO field under %s", path)
		}
		if err := validateSSOValue(fields, children[index], value, target); err != nil {
			return err
		}
	}
	return nil
}

func validateSSOValue(fields []ssoField, field ssoField, value any, target schema.Target) error {
	if err := schema.ValidateKey(schema.FamilyDeclaration, extensibleSSOType, field.Path, target); err != nil {
		return err
	}
	invalid := func() error { return fmt.Errorf("%s has an invalid %s value", field.Path, field.ValueType) }
	switch field.ValueType {
	case "dictionary":
		object, ok := value.(map[string]any)
		if !ok || object == nil {
			return invalid()
		}
		return validateSSOObject(fields, object, field.Path, target)
	case "array":
		values, ok := value.([]any)
		if !ok {
			return invalid()
		}
		children := ssoChildren(fields, field.Path)
		if len(children) != 1 {
			return fmt.Errorf("invalid extensible SSO array descriptor")
		}
		for _, entry := range values {
			if err := validateSSOValue(fields, children[0], entry, target); err != nil {
				return err
			}
		}
	case "string", "data":
		text, ok := value.(string)
		if !ok || (field.Required && strings.TrimSpace(text) == "") {
			return invalid()
		}
		if len(field.Range) > 0 && !slices.Contains(field.Range, text) {
			return invalid()
		}
		if field.ValueType == "data" {
			if _, err := base64.StdEncoding.Strict().DecodeString(text); err != nil {
				return invalid()
			}
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return invalid()
		}
	case "integer":
		number, ok := value.(float64)
		if !ok || math.IsNaN(number) || math.IsInf(number, 0) || math.Trunc(number) != number {
			return invalid()
		}
		// Match MDM status facts and the browser's Number.isSafeInteger
		// representation bound, independently of Apple's field limits.
		if number < -(1<<53-1) || number > 1<<53-1 {
			return invalid()
		}
		for _, bound := range []struct {
			text    string
			minimum bool
		}{{field.Minimum, true}, {field.Maximum, false}} {
			if bound.text == "" {
				continue
			}
			limit, err := strconv.ParseFloat(bound.text, 64)
			if err != nil {
				return fmt.Errorf("invalid extensible SSO numeric descriptor")
			}
			if (bound.minimum && number < limit) || (!bound.minimum && number > limit) {
				return invalid()
			}
		}
		if len(field.Range) > 0 && !slices.Contains(field.Range, strconv.FormatFloat(number, 'f', -1, 64)) {
			return invalid()
		}
	case "any":
		// Opaque schema-defined extension data is not interpreted as a provider
		// contract. The authoring UI need not expose this shape.
	default:
		return fmt.Errorf("unsupported extensible SSO descriptor type")
	}
	return nil
}
