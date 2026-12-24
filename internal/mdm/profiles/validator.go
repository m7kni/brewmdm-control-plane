// Package profiles validates unsigned configuration profiles before persistence.
package profiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

var ErrInvalidProfile = errors.New("invalid unsigned configuration profile")
var ErrSignedProfile = errors.New("signed profiles are not accepted")

var (
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

const maximumPlistDepth = 64

// Validator bounds profile input. It has no storage dependency and retains no
// uploaded bytes.
type Validator struct {
	maxProfileBytes int
}

func NewValidator(maxProfileBytes int) (*Validator, error) {
	if maxProfileBytes <= 0 {
		return nil, fmt.Errorf("%w: positive profile limit is required", ErrInvalidProfile)
	}
	return &Validator{maxProfileBytes: maxProfileBytes}, nil
}

// Profile is validated immutable profile evidence. Raw is copied so a caller
// can persist byte-exact unsigned input without exposing validator state.
type Profile struct {
	Raw               []byte
	RawSHA256         [sha256.Size]byte
	ProfileIdentifier string
	ProfileUUID       string
	DisplayName       string
	PayloadTypes      []string
	ControlsFileVault bool
	Target            schema.Target

	// patcherPayload flags reserved identifiers and domains for authoring only.
	// Stored profiles must still validate when they are removed or reconciled.
	patcherPayload bool
}

// Inspect validates the bounded unsigned plist envelope without a target.
// Raw-upload policy uses this before any idempotency receipt can be read.
func (validator *Validator) Inspect(raw []byte) ([]string, error) {
	container, err := validator.inspect(raw)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), container.payloadTypes...), nil
}

func (validator *Validator) inspect(raw []byte) (profileContainer, error) {
	if validator == nil || validator.maxProfileBytes <= 0 || len(raw) == 0 || len(raw) > validator.maxProfileBytes {
		return profileContainer{}, ErrInvalidProfile
	}
	if HasAttachedCMSSignature(raw) {
		return profileContainer{}, ErrSignedProfile
	}
	container, err := parseProfilePlist(raw)
	if err != nil {
		return profileContainer{}, ErrInvalidProfile
	}
	return container, nil
}

// ValidateForLayer checks an immutable profile before a selector has resolved
// to a device. Target-specific schema validation remains a composer decision.
func (validator *Validator) ValidateForLayer(raw []byte) (Profile, error) {
	if validator == nil || validator.maxProfileBytes <= 0 || len(raw) == 0 || len(raw) > validator.maxProfileBytes || HasAttachedCMSSignature(raw) {
		return Profile{}, ErrInvalidProfile
	}
	container, err := parseProfilePlist(raw)
	if err != nil || strings.HasPrefix(container.identifier, "app.brewmdm.") || strings.HasPrefix(container.identifier, "com.brewmdm.layer.") || strings.HasPrefix(container.identifier, "com.brewmdm.profile.") || strings.HasPrefix(container.identifier, serviceCertificateIdentifierPrefix) || layering.ThirdPartyPatcherIdentifier(container.identifier) || patcherPayload(container.payloads) {
		return Profile{}, ErrInvalidProfile
	}
	pppc := false
	for _, payload := range container.payloads {
		switch payload.payloadType {
		case "com.apple.mdm", "com.apple.security.scep":
			return Profile{}, ErrInvalidProfile
		case "com.apple.TCC.configuration-profile-policy":
			pppc = true
			if err := validatePPCPSemantics(payload); err != nil {
				return Profile{}, ErrInvalidProfile
			}
		default:
			if pppc {
				return Profile{}, ErrInvalidProfile
			}
		}
	}
	if pppc && len(container.payloads) != 1 {
		return Profile{}, ErrInvalidProfile
	}
	return Profile{Raw: append([]byte(nil), raw...), RawSHA256: sha256.Sum256(raw), ProfileIdentifier: container.identifier,
		ProfileUUID: container.uuid, DisplayName: container.displayName, PayloadTypes: append([]string(nil), container.payloadTypes...)}, nil
}

// Validate accepts plain XML plist bytes only. CMS is detected before plist
// parsing so every signed upload receives the same product-facing refusal.
func (validator *Validator) Validate(raw []byte, target schema.Target) (Profile, error) {
	if validator == nil || validator.maxProfileBytes <= 0 || len(raw) == 0 || len(raw) > validator.maxProfileBytes || !completeTarget(target) {
		return Profile{}, ErrInvalidProfile
	}
	if HasAttachedCMSSignature(raw) {
		return Profile{}, ErrSignedProfile
	}
	container, err := parseProfilePlist(raw)
	if err != nil {
		return Profile{}, ErrInvalidProfile
	}
	if err := validateFileVaultSemantics(container.payloads); err != nil {
		return Profile{}, ErrInvalidProfile
	}
	// The profile envelope (for example PayloadRemovalDisallowed) has its own
	// generated User Enrollment availability under the TopLevel pseudo-payload.
	topLevel := make([][]string, 0, len(container.topLevelKeys))
	for _, key := range container.topLevelKeys {
		topLevel = append(topLevel, []string{key})
	}
	if err := schema.UserEnrollmentRefusal(schema.FamilyProfile, "TopLevel", topLevel, target); err != nil {
		return Profile{}, fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	for _, payload := range container.payloads {
		if err := validateManagedLoginContainers(payload); err != nil {
			return Profile{}, ErrInvalidProfile
		}
		// A payload type outside Apple's namespace and generated schema is a
		// third-party preference domain, checked by its own bounded validator.
		if !custompref.IsAppleDomain(payload.payloadType) && !custompref.IsGeneratedProfileType(payload.payloadType) {
			if err := validateThirdPartyPayload(payload, target); err != nil {
				return Profile{}, err
			}
			continue
		}
		if !payloadEnabledTrue(payload.value.dict) {
			return Profile{}, &ErrPayloadEnabled{Payload: payload.payloadType}
		}
		if err := schema.ValidateRawProfileKeys(payload.payloadType, rawProfileKeyPaths(payload.value), target); err != nil {
			if errors.Is(err, schema.ErrUserEnrollmentForbidden) {
				// Keep Apple's User Enrollment reason on the error chain; the
				// public HTTP body stays the closed invalid-profile code.
				return Profile{}, fmt.Errorf("%w: %w", ErrInvalidProfile, err)
			}
			// A supervision refusal is the generated table's verdict on one
			// payload or key. Name it so the 400 can say what to remove.
			var rawKey *schema.RawKeyError
			if (errors.Is(err, schema.ErrSupervisionRequired) || errors.Is(err, schema.ErrKnownSupervisionRequired)) && errors.As(err, &rawKey) {
				return Profile{}, &ErrSupervisedKey{Payload: rawKey.Payload, Key: rawKey.Key, Err: err}
			}
			// A key the generated tables do not offer this platform, removed at
			// this OS, or absent from Apple's schema is named the same way.
			if cause := keyRefusalCause(err); cause != "" && errors.As(err, &rawKey) {
				refused := &ErrRefusedKey{Payload: rawKey.Payload, Key: rawKey.Key, Cause: cause, Err: err}
				if rawKey.Replacement != nil {
					refused.Replacement = rawKey.Replacement.PayloadType
				}
				return Profile{}, refused
			}
			return Profile{}, ErrInvalidProfile
		}
		if payload.payloadType == "com.apple.extensiblesso" && !validPlatformSSO(payload.value.dict["PlatformSSO"], target) {
			return Profile{}, ErrInvalidProfile
		}
		if payload.payloadType == schema.HomeScreenLayoutPayloadType && !validHomeScreenLayout(payload.value) {
			return Profile{}, ErrInvalidProfile
		}
		if err := validatePPCPSemantics(payload); err != nil {
			return Profile{}, ErrInvalidProfile
		}
	}
	rawDigest := sha256.Sum256(raw)
	return Profile{
		Raw: append([]byte(nil), raw...), RawSHA256: rawDigest,
		ProfileIdentifier: container.identifier, ProfileUUID: container.uuid, DisplayName: container.displayName,
		PayloadTypes: append([]string(nil), container.payloadTypes...), ControlsFileVault: controlsFileVault(container.payloads), Target: target,
		patcherPayload: patcherPayload(container.payloads),
	}, nil
}

// The shared validator checks only immutable cross-payload structure. Whether
// the certificate still belongs to the active epoch is checked on each editor
// save, not when historical assigned bytes are revalidated.
func validateFileVaultSemantics(payloads []profilePayload) error {
	var cert, escrow, enable *profilePayload
	var certificateCount, escrowCount, enableCount int
	for i := range payloads {
		p := &payloads[i]
		switch p.payloadType {
		case "com.apple.security.pkcs1":
			certificateCount++
			cert = p
		case "com.apple.security.FDERecoveryKeyEscrow":
			escrowCount++
			escrow = p
		case "com.apple.MCX.FileVault2":
			enableCount++
			enable = p
		}
	}
	// Legacy raw profiles can contain a single enablement or foreign escrow
	// payload. P4 refuses them as competing sources rather than retroactively
	// invalidating their original delivery during authority-union validation.
	if cert == nil || escrow == nil {
		return nil
	}
	if certificateCount != 1 || escrowCount != 1 || enableCount > 1 || (len(payloads) != 2 && len(payloads) != 3) {
		return ErrInvalidProfile
	}
	if len(payloads) == 3 && enable == nil {
		return ErrInvalidProfile
	}
	certUUID, certOK := stringField(cert.value, "PayloadUUID")
	escrowUUID, escrowOK := stringField(escrow.value, "EncryptCertPayloadUUID")
	if !certOK || !escrowOK || certUUID != escrowUUID {
		return ErrInvalidProfile
	}
	if enable == nil {
		return nil
	}
	fixed, ok := stringField(enable.value, "Enable")
	deferEnable, deferred := booleanField(enable.value, "Defer")
	useKey, hasKey := booleanField(enable.value, "UseRecoveryKey")
	if !ok || fixed != "On" || !deferred || !deferEnable || !hasKey || !useKey {
		return ErrInvalidProfile
	}
	for _, forbidden := range []string{"OutputPath", "Certificate", "PayloadCertificateUUID", "Username", "Password", "UseKeychain", "ForceEnableInSetupAssistant"} {
		if _, found := enable.value.dict[forbidden]; found {
			return ErrInvalidProfile
		}
	}
	if bypass, found := integerField(enable.value, "DeferForceAtUserLoginMaxBypassAttempts"); found && (bypass < -1 || bypass > 9999) {
		return ErrInvalidProfile
	}
	return nil
}

func controlsFileVault(payloads []profilePayload) bool {
	for _, payload := range payloads {
		switch payload.payloadType {
		case "com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2":
			return true
		case "com.apple.MCX":
			for _, key := range []string{"dontAllowFDEDisable", "dontAllowFDEEnable", "DestroyFVKeyOnStandby"} {
				if _, exists := payload.value.dict[key]; exists {
					return true
				}
			}
		}
	}
	return false
}

// validatePPCPSemantics supplies the cross-field checks deliberately absent
// from Apple's per-key schema. It is called by raw upload and by the editor's
// generated bytes, so neither surface can bypass the same policy.
func validatePPCPSemantics(payload profilePayload) error {
	if payload.payloadType != "com.apple.TCC.configuration-profile-policy" {
		return nil
	}
	maxRequirementBytes, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
	if err != nil {
		return err
	}
	services, ok := payload.value.dict["Services"]
	if !ok || services.kind != "dict" || len(services.dict) == 0 {
		return errors.New("PPPC Services is required")
	}
	entryCount := 0
	for serviceName, entries := range services.dict {
		if entries.kind != "array" || len(entries.array) == 0 {
			return errors.New("PPPC service entries are required")
		}
		for _, entry := range entries.array {
			entryCount++
			if entryCount > 512 || entry.kind != "dict" {
				return errors.New("PPPC entry bound exceeded")
			}
			identifier, identifierOK := stringField(entry, "Identifier")
			identifierType, typeOK := stringField(entry, "IdentifierType")
			codeRequirement, codeOK := stringField(entry, "CodeRequirement")
			authorization, authorizationOK := stringField(entry, "Authorization")
			allowed, allowedOK := booleanField(entry, "Allowed")
			if !identifierOK || identifier == "" || len(identifier) > 1024 || !typeOK || (identifierType != "bundleID" && identifierType != "path") || !codeOK || strings.TrimSpace(codeRequirement) == "" || len(codeRequirement) > maxRequirementBytes || authorizationOK == allowedOK {
				return errors.New("PPPC entry is invalid")
			}
			if authorizationOK && !generatedPPPCValueAllowed("Authorization", authorization) {
				return errors.New("PPPC authorization is invalid")
			}
			if authorization == "AllowStandardUserToSetSystemService" && serviceName != "ListenEvent" && serviceName != "ScreenCapture" {
				return errors.New("PPPC standard-user authorization is invalid for service")
			}
			if pppcDenialOnlyService(serviceName) && (allowed || authorization == "Allow") {
				return errors.New("PPPC service cannot be granted")
			}
			receiverIdentifier, receiverIdentifierOK := stringField(entry, "AEReceiverIdentifier")
			receiverType, receiverTypeOK := stringField(entry, "AEReceiverIdentifierType")
			receiverRequirement, receiverRequirementOK := stringField(entry, "AEReceiverCodeRequirement")
			if serviceName == "AppleEvents" {
				if !receiverIdentifierOK || receiverIdentifier == "" || !receiverTypeOK || (receiverType != "bundleID" && receiverType != "path") || !receiverRequirementOK || strings.TrimSpace(receiverRequirement) == "" {
					return errors.New("PPPC AppleEvents receiver identity is required")
				}
			} else if receiverIdentifierOK || receiverTypeOK || receiverRequirementOK {
				return errors.New("PPPC AppleEvents receiver identity is forbidden for service")
			}
		}
	}
	return nil
}

func generatedPPPCValueAllowed(wireKey, value string) bool {
	for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
		if field.WireKey != wireKey {
			continue
		}
		for _, allowed := range field.Range {
			if allowed == value {
				return true
			}
		}
	}
	return false
}

func pppcDenialOnlyService(service string) bool {
	path := "Services." + service
	for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
		if field.Path == path {
			return strings.Contains(field.Help, "can't grant access") || strings.Contains(field.Help, "can only deny") || strings.Contains(field.Help, "can't be given")
		}
	}
	return false
}

func booleanField(value plistValue, key string) (bool, bool) {
	field, ok := value.dict[key]
	if !ok || (field.kind != "true" && field.kind != "false") {
		return false, false
	}
	return field.kind == "true", true
}

func completeTarget(target schema.Target) bool {
	return schema.ValidateTarget(target) == nil
}

// cmsContentInfo deliberately inspects only the CMS framing needed to detect
// an attached CMS payload. It does not validate, trust, quarantine or resign.
type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// HasAttachedCMSSignature reports whether raw is a complete DER CMS SignedData
// envelope. It is retained solely to refuse signed uploads.
func HasAttachedCMSSignature(raw []byte) bool {
	var outer cmsContentInfo
	rest, err := asn1.Unmarshal(raw, &outer)
	return err == nil && len(rest) == 0 && outer.ContentType.Equal(oidSignedData) && len(outer.Content.Bytes) > 0
}

type profileContainer struct {
	identifier   string
	uuid         string
	displayName  string
	payloadTypes []string
	payloads     []profilePayload
	topLevelKeys []string
	topLevel     map[string]plistValue
}

type profilePayload struct {
	payloadType string
	value       plistValue
}

type plistValue struct {
	kind  string
	text  string
	dict  map[string]plistValue
	array []plistValue
}

func parseProfilePlist(content []byte) (profileContainer, error) {
	return readProfilePlist(xml.NewDecoder(bytes.NewReader(content)))
}

func readProfilePlist(decoder xml.TokenReader) (profileContainer, error) {
	root, err := nextSignificantToken(decoder)
	if err != nil {
		return profileContainer{}, err
	}
	start, ok := root.(xml.StartElement)
	if !ok || start.Name.Space != "" || start.Name.Local != "plist" {
		return profileContainer{}, errors.New("plist root is invalid")
	}
	value, err := parsePlistValue(decoder, 1)
	if err != nil || value.kind != "dict" {
		return profileContainer{}, errors.New("profile plist root must be a dictionary")
	}
	end, err := nextSignificantToken(decoder)
	if err != nil {
		return profileContainer{}, err
	}
	if closing, ok := end.(xml.EndElement); !ok || closing.Name != start.Name {
		return profileContainer{}, errors.New("profile plist is incomplete")
	}
	if trailing, err := nextSignificantToken(decoder); !errors.Is(err, io.EOF) || trailing != nil {
		return profileContainer{}, errors.New("profile plist has trailing content")
	}
	return extractProfileContainer(value)
}

func parsePlistValue(decoder xml.TokenReader, depth int) (plistValue, error) {
	token, err := nextSignificantToken(decoder)
	if err != nil {
		return plistValue{}, err
	}
	start, ok := token.(xml.StartElement)
	if !ok || start.Name.Space != "" {
		return plistValue{}, errors.New("plist value is invalid")
	}
	return parsePlistValueFromStart(decoder, start, depth)
}

func parsePlistValueFromStart(decoder xml.TokenReader, start xml.StartElement, depth int) (plistValue, error) {
	if depth > maximumPlistDepth || start.Name.Space != "" || len(start.Attr) != 0 {
		return plistValue{}, errors.New("plist value is invalid")
	}
	switch start.Name.Local {
	case "dict":
		return parsePlistDictionary(decoder, start, depth)
	case "array":
		return parsePlistArray(decoder, start, depth)
	case "string", "integer", "real", "data", "date":
		text, err := readStrictPlistScalar(decoder, start)
		if err != nil || !validPlistScalar(start.Name.Local, text) {
			return plistValue{}, errors.New("plist scalar is invalid")
		}
		return plistValue{kind: start.Name.Local, text: text}, nil
	case "true", "false":
		end, err := nextSignificantToken(decoder)
		if err != nil {
			return plistValue{}, err
		}
		if closing, ok := end.(xml.EndElement); !ok || closing.Name != start.Name {
			return plistValue{}, errors.New("plist boolean is invalid")
		}
		return plistValue{kind: start.Name.Local}, nil
	default:
		return plistValue{}, errors.New("unsupported plist value")
	}
}

func parsePlistDictionary(decoder xml.TokenReader, start xml.StartElement, depth int) (plistValue, error) {
	result := plistValue{kind: "dict", dict: make(map[string]plistValue)}
	for {
		token, err := nextSignificantToken(decoder)
		if err != nil {
			return plistValue{}, err
		}
		if closing, ok := token.(xml.EndElement); ok {
			if closing.Name != start.Name {
				return plistValue{}, errors.New("plist dictionary is invalid")
			}
			return result, nil
		}
		keyStart, ok := token.(xml.StartElement)
		if !ok || keyStart.Name.Space != "" || keyStart.Name.Local != "key" {
			return plistValue{}, errors.New("plist dictionary key is invalid")
		}
		if len(keyStart.Attr) != 0 {
			return plistValue{}, errors.New("plist dictionary key is invalid")
		}
		key, err := readStrictPlistScalar(decoder, keyStart)
		if err != nil || key == "" {
			return plistValue{}, errors.New("plist dictionary key is invalid")
		}
		if _, exists := result.dict[key]; exists {
			return plistValue{}, errors.New("plist dictionary has duplicate key")
		}
		value, err := parsePlistValue(decoder, depth+1)
		if err != nil {
			return plistValue{}, err
		}
		result.dict[key] = value
	}
}

func parsePlistArray(decoder xml.TokenReader, start xml.StartElement, depth int) (plistValue, error) {
	result := plistValue{kind: "array"}
	for {
		token, err := nextSignificantToken(decoder)
		if err != nil {
			return plistValue{}, err
		}
		if closing, ok := token.(xml.EndElement); ok {
			if closing.Name != start.Name {
				return plistValue{}, errors.New("plist array is invalid")
			}
			return result, nil
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			return plistValue{}, errors.New("plist array is invalid")
		}
		value, err := parsePlistValueFromStart(decoder, start, depth+1)
		if err != nil {
			return plistValue{}, err
		}
		result.array = append(result.array, value)
	}
}

func readStrictPlistScalar(decoder xml.TokenReader, start xml.StartElement) (string, error) {
	var text strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch value := token.(type) {
		case xml.CharData:
			text.Write(value)
		case xml.EndElement:
			if value.Name != start.Name {
				return "", errors.New("plist scalar is incomplete")
			}
			return text.String(), nil
		default:
			return "", errors.New("plist scalar has nested markup")
		}
	}
}

func validPlistScalar(kind, text string) bool {
	switch kind {
	case "string":
		return true
	case "integer":
		_, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		return err == nil
	case "real":
		value, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
		return err == nil && !math.IsNaN(value) && !math.IsInf(value, 0)
	case "data":
		_, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, text))
		return err == nil
	case "date":
		_, err := time.Parse(time.RFC3339Nano, text)
		return err == nil
	default:
		return false
	}
}

// nextSignificantToken rejects non-whitespace text but otherwise permits the
// ordinary XML processing instructions and comments used by property lists.
func nextSignificantToken(decoder xml.TokenReader) (xml.Token, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if data, ok := token.(xml.CharData); ok {
			if strings.TrimSpace(string(data)) == "" {
				continue
			}
			return nil, errors.New("plist has non-whitespace text")
		}
		switch token.(type) {
		case xml.Comment, xml.ProcInst, xml.Directive:
			continue
		}
		return token, nil
	}
}

func extractProfileContainer(root plistValue) (profileContainer, error) {
	profileType, ok := stringField(root, "PayloadType")
	if !ok || profileType != "Configuration" {
		return profileContainer{}, errors.New("profile payload type is invalid")
	}
	identifier, identifierOK := stringField(root, "PayloadIdentifier")
	profileUUID, uuidOK := stringField(root, "PayloadUUID")
	displayName, _ := stringField(root, "PayloadDisplayName")
	version, versionOK := integerField(root, "PayloadVersion")
	content, contentOK := root.dict["PayloadContent"]
	normalisedProfileUUID, validProfileUUID := normaliseUUID(profileUUID)
	if !identifierOK || identifier == "" || reservedEnrolmentIdentifier(identifier) || !uuidOK || !validProfileUUID || !versionOK || version != 1 || !contentOK || content.kind != "array" || len(content.array) == 0 {
		return profileContainer{}, errors.New("profile container is invalid")
	}
	seenUUIDs := map[string]struct{}{normalisedProfileUUID: {}}
	payloadTypes := make([]string, 0, len(content.array))
	payloads := make([]profilePayload, 0, len(content.array))
	for _, child := range content.array {
		if child.kind != "dict" {
			return profileContainer{}, errors.New("profile payload is invalid")
		}
		payloadType, typeOK := stringField(child, "PayloadType")
		payloadUUID, childUUIDOK := stringField(child, "PayloadUUID")
		childIdentifier, childIdentifierOK := stringField(child, "PayloadIdentifier")
		childVersion, childVersionOK := integerField(child, "PayloadVersion")
		normalisedPayloadUUID, validPayloadUUID := normaliseUUID(payloadUUID)
		if !typeOK || payloadType == "" || reservedEnrolmentPayloadType(payloadType) || agentTrustPayload(payloadType, child) || !childUUIDOK || !validPayloadUUID || !childIdentifierOK || childIdentifier == "" || reservedEnrolmentIdentifier(childIdentifier) || !childVersionOK || childVersion != 1 {
			return profileContainer{}, errors.New("profile payload is invalid")
		}
		if _, exists := seenUUIDs[normalisedPayloadUUID]; exists {
			return profileContainer{}, errors.New("profile payload UUID is duplicated")
		}
		seenUUIDs[normalisedPayloadUUID] = struct{}{}
		payloadTypes = append(payloadTypes, payloadType)
		payloads = append(payloads, profilePayload{payloadType: payloadType, value: child})
	}
	topLevelKeys := make([]string, 0, len(root.dict))
	for key := range root.dict {
		topLevelKeys = append(topLevelKeys, key)
	}
	sort.Strings(topLevelKeys)
	return profileContainer{identifier: identifier, uuid: normalisedProfileUUID, displayName: displayName, payloadTypes: payloadTypes, payloads: payloads, topLevelKeys: topLevelKeys, topLevel: root.dict}, nil
}

func reservedEnrolmentIdentifier(identifier string) bool {
	return strings.HasPrefix(identifier, "app.brewmdm.") || layering.AgentTrustIdentifier(identifier)
}

// serviceCertificateIdentifierPrefix is the namespace of the external SCEP
// service-certificate producer (internal/mdm/servicecert). Only that producer
// may install a profile under it: its SCEP challenge is filled at delivery time
// and never stored, so no uploaded or layered profile may claim the identifier
// and replace or remove a service identity and the networks that use it.
const serviceCertificateIdentifierPrefix = "com.brewmdm.service-cert."

// ThirdPartyPatcherIdentifierPrefix is the namespace of the Third-Party-Patcher
// profiles (internal/mdm/thirdpartypatcher). Its identifiers are stable across
// revisions and one carries a privacy permission, so uploads and layer
// authoring cannot claim them.
const ThirdPartyPatcherIdentifierPrefix = layering.ThirdPartyPatcherIdentifierPrefix

func reservedDirectProfileIdentifier(identifier string) bool {
	return reservedAssignedProfileWithdrawalIdentifier(identifier) || layering.ThirdPartyPatcherIdentifier(identifier)
}

// Use only on a path that requires a locked, directly owned assignment. The
// patcher reservation fences new writes, not withdrawal of older assignments.
func reservedAssignedProfileWithdrawalIdentifier(identifier string) bool {
	return reservedEnrolmentIdentifier(identifier) || strings.HasPrefix(identifier, "com.brewmdm.layer.") || strings.HasPrefix(identifier, serviceCertificateIdentifierPrefix)
}

// The exact management profile is redirected to its lifecycle action, and the
// agent's trust profile stays: the server would not know to send it again.
// Other unassigned identifiers keep the existing namespace rules.
func reservedUnassignedProfileRemovalIdentifier(identifier string) bool {
	return identifier == enrol.ProfileIdentifier || layering.AgentTrustIdentifier(identifier) || reservedDirectProfileIdentifier(identifier) && !reservedEnrolmentIdentifier(identifier)
}

// patcherPayload also checks domains inside Apple's managed preferences wrapper.
func patcherPayload(payloads []profilePayload) bool {
	return refusePatcherDomains(payloads) != nil || slices.ContainsFunc(payloads, func(payload profilePayload) bool {
		identifier, _ := stringField(payload.value, "PayloadIdentifier")
		return layering.ThirdPartyPatcherIdentifier(identifier)
	})
}

// refusePatcherDomains names the patcher domain that a payload carries, as its
// type or inside Apple's managed preferences wrapper.
func refusePatcherDomains(payloads []profilePayload) error {
	for _, payload := range payloads {
		if err := custompref.RefusePatcherDomain(payload.payloadType, "PayloadType"); err != nil {
			return err
		}
		if payload.payloadType == "com.apple.ManagedClient.preferences" {
			for domain := range payload.value.dict["PayloadContent"].dict {
				if err := custompref.RefusePatcherDomain(domain, "PayloadContent"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func reservedEnrolmentPayloadType(payloadType string) bool {
	return payloadType == "com.apple.mdm" || payloadType == "com.apple.security.scep"
}

// agentTrustPayload is true for the settings that tell the agent which policy
// key to accept, also inside Apple's managed preferences wrapper. Only the
// server's own trust profile may set them (internal/mdm/agentrollout). Letter
// case is ignored, so that a variant cannot slip past.
func agentTrustPayload(payloadType string, payload plistValue) bool {
	reserved := func(domain string) bool {
		return strings.EqualFold(domain, "app.brewmdm.agent-trust") || strings.EqualFold(domain, "uk.brewmdm.agent-trust")
	}
	if strings.EqualFold(payloadType, "com.apple.ManagedClient.preferences") {
		for domain := range payload.dict["PayloadContent"].dict {
			if reserved(domain) {
				return true
			}
		}
	}
	return reserved(payloadType)
}

func rawProfileKeyPaths(value plistValue) [][]string {
	paths := make([][]string, 0)
	var visit func(plistValue, []string)
	visit = func(current plistValue, prefix []string) {
		switch current.kind {
		case "dict":
			for key, child := range current.dict {
				if len(prefix) == 0 && isProfileEnvelopeKey(key) {
					continue
				}
				path := append(append([]string(nil), prefix...), key)
				paths = append(paths, path)
				visit(child, path)
			}
		case "array":
			for _, child := range current.array {
				visit(child, prefix)
			}
		}
	}
	visit(value, nil)
	// Dictionary iteration order is random; sort so the first refused key, and
	// therefore the key a refusal names, is the same on every save.
	sort.SliceStable(paths, func(i, j int) bool { return slices.Compare(paths[i], paths[j]) < 0 })
	return paths
}

func isProfileEnvelopeKey(key string) bool { return schema.IsProfileEnvelopeKey(key) }

func stringField(value plistValue, key string) (string, bool) {
	field, ok := value.dict[key]
	return field.text, ok && field.kind == "string"
}

func integerField(value plistValue, key string) (int64, bool) {
	field, ok := value.dict[key]
	if !ok || field.kind != "integer" {
		return 0, false
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(field.text), 10, 64)
	return parsed, err == nil
}

func normaliseUUID(value string) (string, bool) {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != strings.ToLower(value) {
		return "", false
	}
	return parsed.String(), true
}

// ErrSupervisedKey is the pre-send refusal of a raw profile payload or key that
// the generated support table marks as requiring supervision, for a target whose
// supervision is absent or unknown. Key is empty when the whole payload type was
// refused. It matches ErrInvalidProfile and unwraps to the typed schema reason.
type ErrSupervisedKey struct {
	Payload string
	Key     string
	Err     error
}

func (e *ErrSupervisedKey) Error() string {
	if e.Key == "" {
		return fmt.Sprintf("%v: payload %s requires supervision", ErrInvalidProfile, e.Payload)
	}
	return fmt.Sprintf("%v: key %s of %s requires supervision", ErrInvalidProfile, e.Key, e.Payload)
}

func (e *ErrSupervisedKey) Is(target error) bool { return target == ErrInvalidProfile }
func (e *ErrSupervisedKey) Unwrap() error        { return e.Err }

// ErrPayloadEnabled refuses a PayloadEnabled key that is not true. Apple's
// schema does not define the key, so nothing says that a device would leave the
// payload out. Payload is the generated type that carries the key, and is empty
// for the profile itself and for a third-party payload. It matches ErrInvalidProfile.
type ErrPayloadEnabled struct{ Payload string }

func (e *ErrPayloadEnabled) Error() string {
	where := "the profile"
	if e.Payload != "" {
		where = e.Payload
	}
	return fmt.Sprintf("%v: PayloadEnabled of %s is not true", ErrInvalidProfile, where)
}

func (e *ErrPayloadEnabled) Is(target error) bool { return target == ErrInvalidProfile }

func payloadEnabledTrue(envelope map[string]plistValue) bool {
	value, present := envelope["PayloadEnabled"]
	return !present || value.kind == "true"
}

// The closed reasons ErrRefusedKey carries; the profile routes publish them as
// the cause of a 400.
const (
	KeyRefusalUnavailableOnPlatform = "unavailable-on-platform"
	KeyRefusalRemovedAtOS           = "removed-at-os"
	KeyRefusalUnknownKey            = "unknown-key"
)

func keyRefusalCause(err error) string {
	switch {
	case errors.Is(err, schema.ErrUnavailableOnPlatform):
		return KeyRefusalUnavailableOnPlatform
	case errors.Is(err, schema.ErrRemovedAtOS):
		return KeyRefusalRemovedAtOS
	case errors.Is(err, schema.ErrUnknownKey):
		return KeyRefusalUnknownKey
	}
	return ""
}

// ErrRefusedKey is the pre-send refusal of a raw profile payload or key that the
// target's platform does not offer, that the target's OS version removed, or that
// Apple's schema does not define. Key is empty when the whole payload type was
// refused. Replacement names the declaration type Apple's schema points a removed
// key to, and is empty when the generated metadata names none. It matches ErrInvalidProfile
// and unwraps to the schema reason.
type ErrRefusedKey struct {
	Payload     string
	Key         string
	Cause       string
	Replacement string
	Err         error
}

func (e *ErrRefusedKey) Error() string {
	subject := "payload " + e.Payload
	if e.Key != "" {
		subject = fmt.Sprintf("key %s of %s", e.Key, e.Payload)
	}
	switch e.Cause {
	case KeyRefusalUnavailableOnPlatform:
		return fmt.Sprintf("%v: %s is unavailable on the target platform", ErrInvalidProfile, subject)
	case KeyRefusalRemovedAtOS:
		if e.Replacement != "" {
			return fmt.Sprintf("%v: %s is removed at the target OS version; use %s", ErrInvalidProfile, subject, e.Replacement)
		}
		return fmt.Sprintf("%v: %s is removed at the target OS version", ErrInvalidProfile, subject)
	}
	return fmt.Sprintf("%v: %s is not in Apple's schema", ErrInvalidProfile, subject)
}

func (e *ErrRefusedKey) Is(target error) bool { return target == ErrInvalidProfile }
func (e *ErrRefusedKey) Unwrap() error        { return e.Err }
