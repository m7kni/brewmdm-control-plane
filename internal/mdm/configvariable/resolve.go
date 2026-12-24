package configvariable

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
)

const (
	// MarkerOpen starts a configuration variable placeholder.
	MarkerOpen = "{{"
	// MarkerClose ends a configuration variable placeholder.
	MarkerClose = "}}"

	defaultEmailTimeout = 2 * time.Second
	maximumPlistDepth   = 64
	// SettingsConfigurationDepth is the remaining value depth, counting the
	// Configuration dictionary as one. The strict parser first descends through
	// the root dictionary, Command dictionary, Settings array and item dictionary.
	SettingsConfigurationDepth = maximumPlistDepth - 4
	plistHeader                = `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n" +
		`<plist version="1.0">`
	plistFooter = `</plist>`
)

// ErrUnresolved is a fixed refusal when a template names an unknown, missing,
// malformed, misplaced or oversized variable. It never carries a variable name,
// template text or expanded value.
var ErrUnresolved = errors.New("configuration variable unresolved")

// LookupFunc resolves one variable name (without outer braces) to its text
// value for a single admitted target. Returning ErrUnresolved or a blank value
// refuses delivery; any other error is a transient infrastructure failure.
type LookupFunc func(name string) (string, error)

// Target resolves the documented variable set lazily for one admitted
// device-channel enrolment inside the caller's transaction.
type Target struct {
	enrolment      uuid.UUID
	channel        string
	opener         EmailOpener
	emailTimeout   time.Duration
	values         map[string]string
	endpointLoaded bool
	endpoint       uuid.UUID
	detailsLoaded  bool
	details        Details
}

// NewTarget binds a device-channel enrolment and its enrolment-scoped facts to
// a lazy variable resolver.
func NewTarget(enrolment uuid.UUID, channel, serial, hardwareUDID string, opener EmailOpener, emailTimeout time.Duration) *Target {
	if emailTimeout <= 0 {
		emailTimeout = defaultEmailTimeout
	}
	return &Target{
		enrolment:    enrolment,
		channel:      channel,
		opener:       opener,
		emailTimeout: emailTimeout,
		values: map[string]string{
			"serial_number": serial,
			"hardware_udid": hardwareUDID,
		},
	}
}

// Lookup resolves one documented variable name for this target.
func (target *Target) Lookup(ctx context.Context, tx pgx.Tx, name string) (string, error) {
	if target == nil {
		return "", ErrUnresolved
	}
	if value, ok := target.values[name]; ok {
		if strings.TrimSpace(value) == "" {
			return "", ErrUnresolved
		}
		return value, nil
	}
	var value string
	var err error
	switch name {
	case "device_name":
		value, err = DeviceName(ctx, tx, target.enrolment)
	case "user_name", "user_email", "department", "location", "asset_tag":
		var endpoint uuid.UUID
		endpoint, err = target.ResolveEndpoint(ctx, tx)
		if err != nil {
			return "", err
		}
		if endpoint == uuid.Nil {
			return "", ErrUnresolved
		}
		value, err = target.endpointValue(ctx, tx, endpoint, name)
	default:
		id, found := strings.CutPrefix(name, "custom_attribute:")
		attributeID, parseErr := canonicalid.Read(id)
		if !found || parseErr != nil {
			return "", ErrUnresolved
		}
		var endpoint uuid.UUID
		endpoint, err = target.ResolveEndpoint(ctx, tx)
		if err != nil {
			return "", err
		}
		value, err = CustomAttributeForEnrolment(ctx, tx, target.enrolment, endpoint, attributeID)
	}
	if err != nil {
		return "", err
	}
	target.values[name] = value
	if strings.TrimSpace(value) == "" {
		return "", ErrUnresolved
	}
	return value, nil
}

// ResolveEndpoint returns the cached correlation used by Lookup itself. A nil
// UUID means that only the existing enrolment-scoped lookup may resolve an attribute.
func (target *Target) ResolveEndpoint(ctx context.Context, tx pgx.Tx) (uuid.UUID, error) {
	if !target.endpointLoaded {
		id, err := Endpoint(ctx, tx, target.channel)
		if err != nil {
			return uuid.Nil, err
		}
		target.endpoint = id
		target.endpointLoaded = true
	}
	return target.endpoint, nil
}

func (target *Target) endpointValue(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID, name string) (string, error) {
	switch name {
	case "user_name":
		return AssignedName(ctx, tx, endpoint)
	case "user_email":
		bounded, cancel := context.WithTimeout(ctx, target.emailTimeout)
		defer cancel()
		return AssignedEmail(bounded, tx, target.opener, endpoint, nil)
	case "department", "location", "asset_tag":
		if !target.detailsLoaded {
			details, err := DeviceDetails(ctx, tx, endpoint)
			if err != nil {
				return "", err
			}
			target.details = details
			target.detailsLoaded = true
		}
		switch name {
		case "department":
			return target.details.Department, nil
		case "location":
			return target.details.Location, nil
		default:
			return target.details.AssetTag, nil
		}
	default:
		return "", ErrUnresolved
	}
}

const (
	customAttributeDefinitionSetsSQL = `SELECT canonical_document, created_at, admin_definition_ids::text[]
FROM custom_attribute_definition_sets ORDER BY revision DESC`

	customAttributeEndpointAdminValueSQL = `SELECT v.value #>> '{}' FROM custom_attribute_admin_values v
WHERE v.subject_kind='endpoint' AND v.subject_id=$1 AND v.definition_id=$2
  AND v.value_type=$3 AND v.updated_at>=$4
  AND (v.value_type, jsonb_typeof(v.value)) IN
    (('string','string'),('date-time','string'),('integer','number'),('boolean','boolean'))`

	customAttributeEnrolmentAdminValueSQL = `SELECT v.value #>> '{}' FROM custom_attribute_admin_values v
JOIN mdm_enrolments AS enrolment ON enrolment.id=v.subject_id
WHERE v.subject_kind='enrolment' AND v.subject_id=$1 AND v.definition_id=$2
  AND v.value_type=$3 AND v.updated_at>=$4
  AND ` + devicesubject.AgentlessEligibility + `
  AND (v.value_type, jsonb_typeof(v.value)) IN
    (('string','string'),('date-time','string'),('integer','number'),('boolean','boolean'))`

	customAttributeReportedValueSQL = `SELECT v.value #>> '{}', v.source='script' FROM custom_attribute_values v
LEFT JOIN (SELECT revision,body IS NOT NULL AS active,created_at FROM custom_attribute_scripts
           WHERE definition_id=$2 ORDER BY revision DESC LIMIT 1) latest ON true
WHERE v.device_id=$1 AND v.definition_id=$2 AND v.value_type=$3
  AND v.accepted_at>=$4 AND v.collected_at<=v.accepted_at AND NOT v.stale
  AND (
    (v.source='agent' AND latest.active IS NOT TRUE AND (latest.created_at IS NULL OR date_trunc('second',v.collected_at)>latest.created_at) AND EXISTS (
      SELECT 1 FROM custom_attribute_reports report
      WHERE report.device_id=v.device_id AND report.collected_at=v.collected_at
    ))
    OR (v.source='script' AND latest.active AND v.script_revision=latest.revision)
  )
  AND (v.value_type, jsonb_typeof(v.value)) IN
    (('string','string'),('date-time','string'),('integer','number'),('boolean','boolean'))`
)

// The generic lookup seam has no destination schema. Return a typed refusal,
// never a cacheable string, for script results. Only the profile display slot
// may consume it. The diagnostic stays fixed and value-free.
type displayOnly struct{ value string }

func (*displayOnly) Error() string { return ErrUnresolved.Error() }
func (*displayOnly) Unwrap() error { return ErrUnresolved }

// CustomAttributeForEnrolment resolves a current custom attribute definition's
// value from an agent report or an operator-set
// admin value (for a correlated endpoint or an agentless device enrolment).
// Script values refuse generic use with ErrUnresolved. A deleted, retyped,
// stale or republished-before-publication value never resolves.
func CustomAttributeForEnrolment(ctx context.Context, tx pgx.Tx, enrolment, endpoint, id uuid.UUID) (string, error) {
	rows, err := tx.Query(ctx, customAttributeDefinitionSetsSQL)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var valueType string
	var published time.Time
	var isAdmin bool
	found := false
	for rows.Next() {
		var raw []byte
		var created time.Time
		var adminIDs []string
		if err := rows.Scan(&raw, &created, &adminIDs); err != nil {
			return "", err
		}
		set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			return "", errors.New("configuration variable definitions unavailable")
		}
		has := false
		var rowType string
		rowAdmin := slices.Contains(adminIDs, id.String())
		for _, definition := range set.Definitions {
			if definition.DefinitionID == id.String() {
				has = true
				rowType = definition.ValueType
				if !found {
					valueType = definition.ValueType
					isAdmin = rowAdmin
				}
			}
		}
		if !has || (found && (rowType != valueType || rowAdmin != isAdmin)) {
			break
		}
		found, published = true, created
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	rows.Close()
	if isAdmin {
		if endpoint != uuid.Nil {
			return optionalText(tx.QueryRow(ctx, customAttributeEndpointAdminValueSQL, endpoint, id, valueType, published))
		}
		if enrolment == uuid.Nil {
			return "", nil
		}
		return optionalText(tx.QueryRow(ctx, customAttributeEnrolmentAdminValueSQL, enrolment, id, valueType, published))
	}
	if endpoint == uuid.Nil {
		return "", nil
	}
	var value string
	var scripted bool
	err = tx.QueryRow(ctx, customAttributeReportedValueSQL, endpoint, id, valueType, published).Scan(&value, &scripted)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if scripted {
		return "", &displayOnly{value: value}
	}
	return value, nil
}

// HasRawMarker reports whether raw contains the literal variable opening marker.
func HasRawMarker(raw []byte) bool {
	return bytes.Contains(raw, []byte(MarkerOpen))
}

// HasJSONMarker reports whether a JSON document contains a variable marker in
// any decoded key or string, including Unicode-escaped forms such as \u007b.
func HasJSONMarker(raw []byte) bool {
	if HasRawMarker(raw) {
		return true
	}
	if !bytes.Contains(raw, []byte(`\u`)) && !bytes.Contains(raw, []byte(`\U`)) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		return true
	}
	return jsonHasMarker(doc)
}

func jsonHasMarker(value any) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(typed, MarkerOpen)
	case map[string]any:
		for key, child := range typed {
			if strings.Contains(key, MarkerOpen) || jsonHasMarker(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(typed, jsonHasMarker)
	}
	return false
}

// HasXMLMarker reports whether an XML document contains a variable marker in
// raw bytes or decoded XML character data (including numeric entities such as
// &#123;&#123; and split CDATA sections).
func HasXMLMarker(raw []byte) bool {
	if HasRawMarker(raw) {
		return true
	}
	if !bytes.Contains(raw, []byte("&#")) && !bytes.Contains(raw, []byte("<![CDATA[")) {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var current bytes.Buffer
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return bytes.Contains(current.Bytes(), []byte(MarkerOpen))
		}
		if err != nil {
			return true
		}
		switch data := token.(type) {
		case xml.CharData:
			current.Write(data)
			if bytes.Contains(current.Bytes(), []byte(MarkerOpen)) {
				return true
			}
		case xml.StartElement, xml.EndElement:
			current.Reset()
		}
	}
}

// HasDataAssetMarker reports whether a hosted com.apple.asset.data file carries
// template markers in a structured or text configuration media type. Opaque
// binary archives (such as application/zip or application/octet-stream) return
// false so binary content is not misclassified.
func HasDataAssetMarker(contentType string, content []byte) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch {
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return HasJSONMarker(content)
	case mediaType == "application/plist" || mediaType == "application/x-plist" ||
		mediaType == "application/xml" || mediaType == "text/xml" || strings.HasSuffix(mediaType, "+xml"):
		return HasXMLMarker(content)
	case strings.HasPrefix(mediaType, "text/"):
		return HasRawMarker(content)
	default:
		return false
	}
}

// ExpandString substitutes all {{name}} placeholders in text in a single pass,
// decrementing remaining for every byte written. Unclosed placeholders, unknown
// or blank values, expanded values that themselves contain "{{", and outputs
// exceeding remaining fail with ErrUnresolved.
func ExpandString(text string, lookup LookupFunc, remaining *uint64) (string, error) {
	if !strings.Contains(text, MarkerOpen) {
		return text, nil
	}
	if lookup == nil || remaining == nil {
		return "", ErrUnresolved
	}
	var rendered strings.Builder
	appendText := func(part string) bool {
		if uint64(len(part)) > *remaining {
			return false
		}
		*remaining -= uint64(len(part))
		rendered.WriteString(part)
		return true
	}
	for {
		prefix, rest, templated := strings.Cut(text, MarkerOpen)
		if !appendText(prefix) {
			return "", ErrUnresolved
		}
		if !templated {
			return rendered.String(), nil
		}
		name, suffix, closed := strings.Cut(rest, MarkerClose)
		if !closed || name == "" {
			return "", ErrUnresolved
		}
		value, err := lookup(name)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(value) == "" || strings.Contains(value, MarkerOpen) || !appendText(value) {
			return "", ErrUnresolved
		}
		text = suffix
	}
}

// ExpandJSON expands placeholders in every string value of a JSON object
// payload, preserving numbers and leaving values for which skip returns true
// untouched. Keys containing "{{" are refused with ErrUnresolved. When no
// placeholder is present, raw is returned unchanged with changed=false.
func ExpandJSON(raw []byte, maxBytes uint64, lookup LookupFunc, skip func(string) bool) ([]byte, bool, error) {
	if !HasJSONMarker(raw) {
		return raw, false, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil || payload == nil {
		return nil, false, ErrUnresolved
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, false, ErrUnresolved
	}
	remaining := maxBytes
	changed := false
	var walk func(any) (any, error)
	walk = func(value any) (any, error) {
		switch typed := value.(type) {
		case string:
			if skip != nil && skip(typed) {
				return typed, nil
			}
			if !strings.Contains(typed, MarkerOpen) {
				return typed, nil
			}
			expanded, err := ExpandString(typed, lookup, &remaining)
			if err != nil {
				return nil, err
			}
			changed = true
			return expanded, nil
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if strings.Contains(key, MarkerOpen) {
					return nil, ErrUnresolved
				}
				next, err := walk(typed[key])
				if err != nil {
					return nil, err
				}
				typed[key] = next
			}
			return typed, nil
		case []any:
			for index, item := range typed {
				next, err := walk(item)
				if err != nil {
					return nil, err
				}
				typed[index] = next
			}
			return typed, nil
		default:
			return value, nil
		}
	}
	if _, err := walk(payload); err != nil {
		return nil, false, err
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, false, ErrUnresolved
	}
	if uint64(len(encoded)) > maxBytes {
		clear(encoded)
		return nil, false, ErrUnresolved
	}
	return encoded, true, nil
}

// ExpandProfilePlist expands placeholders in every string value of an unsigned
// XML configuration profile except PayloadType, PayloadIdentifier and
// PayloadUUID. Keys, non-string scalars and protected identity keys carrying
// "{{" are refused with ErrUnresolved. Non-string values (including binary
// <data>, integers, reals, dates and booleans) are preserved verbatim.
func ExpandProfilePlist(raw []byte, maxBytes uint64, lookup LookupFunc) ([]byte, bool, error) {
	if !HasXMLMarker(raw) {
		return raw, false, nil
	}
	root, err := parseStrictXMLPlist(raw)
	if err != nil || root.kind != "dict" {
		return nil, false, ErrUnresolved
	}
	remaining := maxBytes
	changed := false
	// Only the Configuration envelope's own scalar display name has a known
	// display schema. A same-named key inside a payload is not that field.
	kind := plistDictLookup(&root, "PayloadType")
	configuration := kind != nil && kind.kind == "string" && kind.text == "Configuration"
	for index := range root.entries {
		entry := &root.entries[index]
		if strings.Contains(entry.key, MarkerOpen) {
			return nil, false, ErrUnresolved
		}
		resolve := lookup
		if configuration && entry.key == "PayloadDisplayName" && entry.value.kind == "string" && lookup != nil {
			resolve = func(name string) (string, error) {
				value, err := lookup(name)
				var restricted *displayOnly
				if errors.As(err, &restricted) {
					return restricted.value, nil
				}
				return value, err
			}
		}
		if err := expandPlistNode(&entry.value, entry.key, isProfileIdentityKey, resolve, &remaining, &changed); err != nil {
			return nil, false, err
		}
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := encodeStrictXMLPlist(root, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return encoded, true, nil
}

// ExpandAppDictionary renders the standalone plist referenced by a managed app.
// It uses the same string-only substitutions as the Settings dictionary.
func ExpandAppDictionary(raw []byte, maxBytes uint64, lookup LookupFunc) ([]byte, error) {
	if !HasXMLMarker(raw) {
		return raw, nil
	}
	root, err := parseStrictXMLPlist(raw)
	if err != nil || root.kind != "dict" {
		return nil, ErrUnresolved
	}
	remaining, changed := maxBytes, false
	if err := expandPlistNode(&root, "", nil, lookup, &remaining, &changed); err != nil {
		return nil, err
	}
	if !changed || plistNodeHasMarker(&root) {
		return nil, ErrUnresolved
	}
	return encodeStrictXMLPlist(root, maxBytes)
}

// ExpandManagedAppConfigCommand expands placeholders in the managed app
// configuration dictionary of an imperative Settings (Item =
// ApplicationConfiguration), InstallApplication or InstallEnterpriseApplication
// command plist. Unrelated commands and unrelated Settings items are left
// unchanged.
func ExpandManagedAppConfigCommand(requestType string, raw []byte, maxBytes uint64, lookup LookupFunc) ([]byte, bool, error) {
	switch requestType {
	case "Settings", "InstallApplication", "InstallEnterpriseApplication":
	default:
		return raw, false, nil
	}
	if !HasXMLMarker(raw) {
		return raw, false, nil
	}
	root, err := parseStrictXMLPlist(raw)
	if err != nil || root.kind != "dict" {
		return nil, false, ErrUnresolved
	}
	commandNode := plistDictLookup(&root, "Command")
	if commandNode == nil || commandNode.kind != "dict" {
		return raw, false, nil
	}
	remaining := maxBytes
	changed := false
	switch requestType {
	case "Settings":
		settingsNode := plistDictLookup(commandNode, "Settings")
		if settingsNode == nil || settingsNode.kind != "array" {
			return raw, false, nil
		}
		for index := range settingsNode.array {
			item := &settingsNode.array[index]
			if item.kind != "dict" {
				continue
			}
			itemKind := plistDictLookup(item, "Item")
			if itemKind == nil || itemKind.kind != "string" || itemKind.text != "ApplicationConfiguration" {
				continue
			}
			for entryIndex := range item.entries {
				entry := &item.entries[entryIndex]
				if strings.Contains(entry.key, MarkerOpen) {
					return nil, false, ErrUnresolved
				}
				if entry.key == "Configuration" {
					if entry.value.kind != "dict" {
						if plistNodeHasMarker(&entry.value) {
							return nil, false, ErrUnresolved
						}
						continue
					}
					if err := expandPlistNode(&entry.value, "", nil, lookup, &remaining, &changed); err != nil {
						return nil, false, err
					}
				} else if plistNodeHasMarker(&entry.value) {
					return nil, false, ErrUnresolved
				}
			}
		}
	case "InstallApplication", "InstallEnterpriseApplication":
		configuration := plistDictLookup(commandNode, "Configuration")
		if configuration == nil {
			return raw, false, nil
		}
		if configuration.kind != "dict" {
			if plistNodeHasMarker(configuration) {
				return nil, false, ErrUnresolved
			}
			return raw, false, nil
		}
		if err := expandPlistNode(configuration, "", nil, lookup, &remaining, &changed); err != nil {
			return nil, false, err
		}
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := encodeStrictXMLPlist(root, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return encoded, true, nil
}

func isProfileIdentityKey(key string) bool {
	return key == "PayloadType" || key == "PayloadIdentifier" || key == "PayloadUUID"
}

type plistDictEntry struct {
	key   string
	value plistNode
}

type plistNode struct {
	kind    string
	text    string
	entries []plistDictEntry
	array   []plistNode
}

func plistDictLookup(dict *plistNode, key string) *plistNode {
	if dict == nil || dict.kind != "dict" {
		return nil
	}
	for index := range dict.entries {
		if dict.entries[index].key == key {
			return &dict.entries[index].value
		}
	}
	return nil
}

func plistNodeHasMarker(node *plistNode) bool {
	if node == nil {
		return false
	}
	switch node.kind {
	case "dict":
		for index := range node.entries {
			if strings.Contains(node.entries[index].key, MarkerOpen) || plistNodeHasMarker(&node.entries[index].value) {
				return true
			}
		}
	case "array":
		for index := range node.array {
			if plistNodeHasMarker(&node.array[index]) {
				return true
			}
		}
	case "string", "integer", "real", "data", "date":
		return strings.Contains(node.text, MarkerOpen)
	}
	return false
}

func expandPlistNode(node *plistNode, parentKey string, refuseKey func(string) bool, lookup LookupFunc, remaining *uint64, changed *bool) error {
	switch node.kind {
	case "dict":
		for index := range node.entries {
			entry := &node.entries[index]
			if strings.Contains(entry.key, MarkerOpen) {
				return ErrUnresolved
			}
			if err := expandPlistNode(&entry.value, entry.key, refuseKey, lookup, remaining, changed); err != nil {
				return err
			}
		}
		return nil
	case "array":
		for index := range node.array {
			if err := expandPlistNode(&node.array[index], "", refuseKey, lookup, remaining, changed); err != nil {
				return err
			}
		}
		return nil
	case "string":
		if !strings.Contains(node.text, MarkerOpen) {
			return nil
		}
		if refuseKey != nil && refuseKey(parentKey) {
			return ErrUnresolved
		}
		expanded, err := ExpandString(node.text, lookup, remaining)
		if err != nil {
			return err
		}
		if !validXML10String(expanded) {
			return ErrUnresolved
		}
		node.text = expanded
		*changed = true
		return nil
	case "integer", "real", "data", "date":
		if strings.Contains(node.text, MarkerOpen) {
			return ErrUnresolved
		}
		return nil
	case "true", "false":
		return nil
	default:
		return ErrUnresolved
	}
}

func validXML10String(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r == 0x09 || r == 0x0A || r == 0x0D || (r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0x10FFFF) {
			continue
		}
		return false
	}
	return true
}

func parseStrictXMLPlist(raw []byte) (plistNode, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	token, err := nextPlistToken(decoder)
	if err != nil {
		return plistNode{}, err
	}
	start, ok := token.(xml.StartElement)
	if !ok || start.Name.Space != "" || start.Name.Local != "plist" {
		return plistNode{}, errors.New("plist root is invalid")
	}
	root, err := parseStrictPlistValue(decoder, 1)
	if err != nil {
		return plistNode{}, err
	}
	end, err := nextPlistToken(decoder)
	if err != nil {
		return plistNode{}, err
	}
	if closing, ok := end.(xml.EndElement); !ok || closing.Name != start.Name {
		return plistNode{}, errors.New("plist root is incomplete")
	}
	if trailing, err := nextPlistToken(decoder); !errors.Is(err, io.EOF) || trailing != nil {
		return plistNode{}, errors.New("plist has trailing content")
	}
	return root, nil
}

func parseStrictPlistValue(decoder *xml.Decoder, depth int) (plistNode, error) {
	token, err := nextPlistToken(decoder)
	if err != nil {
		return plistNode{}, err
	}
	start, ok := token.(xml.StartElement)
	if !ok || start.Name.Space != "" {
		return plistNode{}, errors.New("plist value is invalid")
	}
	return parseStrictPlistFromStart(decoder, start, depth)
}

func parseStrictPlistFromStart(decoder *xml.Decoder, start xml.StartElement, depth int) (plistNode, error) {
	if depth > maximumPlistDepth || start.Name.Space != "" || len(start.Attr) != 0 {
		return plistNode{}, errors.New("plist value is invalid")
	}
	switch start.Name.Local {
	case "dict":
		node := plistNode{kind: "dict"}
		seen := make(map[string]struct{})
		for {
			token, err := nextPlistToken(decoder)
			if err != nil {
				return plistNode{}, err
			}
			if closing, ok := token.(xml.EndElement); ok {
				if closing.Name != start.Name {
					return plistNode{}, errors.New("plist dictionary is invalid")
				}
				return node, nil
			}
			keyStart, ok := token.(xml.StartElement)
			if !ok || keyStart.Name.Space != "" || keyStart.Name.Local != "key" || len(keyStart.Attr) != 0 {
				return plistNode{}, errors.New("plist dictionary key is invalid")
			}
			key, err := readStrictPlistText(decoder, keyStart)
			if err != nil || key == "" {
				return plistNode{}, errors.New("plist dictionary key is invalid")
			}
			if _, duplicate := seen[key]; duplicate {
				return plistNode{}, errors.New("plist dictionary has duplicate key")
			}
			seen[key] = struct{}{}
			value, err := parseStrictPlistValue(decoder, depth+1)
			if err != nil {
				return plistNode{}, err
			}
			node.entries = append(node.entries, plistDictEntry{key: key, value: value})
		}
	case "array":
		node := plistNode{kind: "array"}
		for {
			token, err := nextPlistToken(decoder)
			if err != nil {
				return plistNode{}, err
			}
			if closing, ok := token.(xml.EndElement); ok {
				if closing.Name != start.Name {
					return plistNode{}, errors.New("plist array is invalid")
				}
				return node, nil
			}
			itemStart, ok := token.(xml.StartElement)
			if !ok {
				return plistNode{}, errors.New("plist array item is invalid")
			}
			item, err := parseStrictPlistFromStart(decoder, itemStart, depth+1)
			if err != nil {
				return plistNode{}, err
			}
			node.array = append(node.array, item)
		}
	case "string", "integer", "real", "data", "date":
		text, err := readStrictPlistText(decoder, start)
		if err != nil {
			return plistNode{}, err
		}
		return plistNode{kind: start.Name.Local, text: text}, nil
	case "true", "false":
		end, err := nextPlistToken(decoder)
		if err != nil {
			return plistNode{}, err
		}
		if closing, ok := end.(xml.EndElement); !ok || closing.Name != start.Name {
			return plistNode{}, errors.New("plist boolean is invalid")
		}
		return plistNode{kind: start.Name.Local}, nil
	default:
		return plistNode{}, errors.New("unsupported plist element")
	}
}

func readStrictPlistText(decoder *xml.Decoder, start xml.StartElement) (string, error) {
	var builder strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch value := token.(type) {
		case xml.CharData:
			builder.Write(value)
		case xml.EndElement:
			if value.Name != start.Name {
				return "", errors.New("plist scalar is incomplete")
			}
			return builder.String(), nil
		default:
			return "", errors.New("plist scalar has nested markup")
		}
	}
}

func nextPlistToken(decoder *xml.Decoder) (xml.Token, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if data, ok := token.(xml.CharData); ok {
			if strings.TrimSpace(string(data)) == "" {
				continue
			}
			return nil, errors.New("plist has unexpected text")
		}
		switch token.(type) {
		case xml.Comment, xml.ProcInst, xml.Directive:
			continue
		}
		return token, nil
	}
}

func encodeStrictXMLPlist(root plistNode, maxBytes uint64) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(plistHeader)
	if err := writePlistNode(&buf, root, maxBytes); err != nil {
		clear(buf.Bytes())
		return nil, err
	}
	buf.WriteString(plistFooter)
	if uint64(len(buf.Bytes())) > maxBytes {
		clear(buf.Bytes())
		return nil, ErrUnresolved
	}
	return buf.Bytes(), nil
}

func writePlistNode(buf *bytes.Buffer, node plistNode, maxBytes uint64) error {
	if uint64(len(buf.Bytes())) > maxBytes {
		return ErrUnresolved
	}
	switch node.kind {
	case "dict":
		buf.WriteString("<dict>")
		for _, entry := range node.entries {
			buf.WriteString("<key>")
			if err := xml.EscapeText(buf, []byte(entry.key)); err != nil {
				return ErrUnresolved
			}
			buf.WriteString("</key>")
			if err := writePlistNode(buf, entry.value, maxBytes); err != nil {
				return err
			}
		}
		buf.WriteString("</dict>")
	case "array":
		buf.WriteString("<array>")
		for _, item := range node.array {
			if err := writePlistNode(buf, item, maxBytes); err != nil {
				return err
			}
		}
		buf.WriteString("</array>")
	case "string", "integer", "real", "data", "date":
		buf.WriteByte('<')
		buf.WriteString(node.kind)
		buf.WriteByte('>')
		if err := xml.EscapeText(buf, []byte(node.text)); err != nil {
			return ErrUnresolved
		}
		buf.WriteString("</")
		buf.WriteString(node.kind)
		buf.WriteByte('>')
	case "true":
		buf.WriteString("<true/>")
	case "false":
		buf.WriteString("<false/>")
	default:
		return ErrUnresolved
	}
	if uint64(len(buf.Bytes())) > maxBytes {
		return ErrUnresolved
	}
	return nil
}
