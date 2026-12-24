package schema

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Reasons a declaration payload is refused. They are fixed strings, so a refusal
// never carries a payload value.
const (
	PayloadKeyRequired  = "payload-key-required"
	PayloadKeyUnknown   = "payload-key-unknown"
	PayloadValueType    = "payload-value-type"
	PayloadValueRefused = "payload-value-refused"
	PayloadCondition    = "payload-condition"
)

// Reasons an app.settings binary policy is refused because it could stop the
// BrewMDM agent. Apple's schema allows these payloads; the server does not.
const (
	PayloadAgentDenied     = "payload-agent-denied"
	PayloadAgentIdentity   = "payload-agent-identity"
	PayloadAgentNotAllowed = "payload-agent-not-allowed"
)

// PayloadError is one refusal of a declaration payload by Apple's schema. Path
// is the generated key path. KeyPath is the payload's own path, with array
// positions as segments (ManagedBookmarks.0.Title); it names keys, never values.
type PayloadError struct {
	Path    string
	KeyPath string
	Reason  string
}

func (e *PayloadError) Error() string {
	return fmt.Sprintf("%s at %s", e.Reason, e.KeyPath)
}

// declarationShape is one declaration type's generated fields, indexed for a
// walk of a payload.
type declarationShape struct {
	fields   map[string]BuilderField
	children map[string][]BuilderField
}

// below returns the generated fields of the value at a path. A recursive key
// is described by the ancestor it repeats.
func (shape declarationShape) below(path string) []BuilderField {
	if target := shape.fields[path].RecursesTo; target != "" {
		path = target
	}
	return shape.children[path]
}

func (shape declarationShape) item(path string) (BuilderField, bool) {
	for _, field := range shape.below(path) {
		if field.ArrayItem {
			return field, true
		}
	}
	return BuilderField{}, false
}

var loadDeclarationShapes = sync.OnceValues(func() (map[string]declarationShape, error) {
	return declarationShapes(loadBuilderIndex())
})

func declarationShapes(index builderIndex, err error) (map[string]declarationShape, error) {
	if err != nil {
		return nil, err
	}
	shapes := map[string]declarationShape{}
	for _, entry := range index.document.Types {
		if entry.Family != BuilderFamilyDeclaration {
			continue
		}
		shape := declarationShape{fields: map[string]BuilderField{}, children: map[string][]BuilderField{}}
		for _, field := range entry.Fields {
			parent := ""
			if field.Path != field.WireKey {
				parent = strings.TrimSuffix(field.Path, "."+field.WireKey)
			}
			shape.fields[field.Path] = field
			shape.children[parent] = append(shape.children[parent], field)
		}
		shapes[entry.PayloadType] = shape
	}
	return shapes, nil
}

// declarationShapeFor returns the shape the generic payload checks apply to.
// app.settings is absent: Apple's schema names an element wrapper its wire form
// does not have, so ValidateAppSettings alone judges that type.
func declarationShapeFor(kind string) (declarationShape, bool, error) {
	if kind == appSettingsType {
		return declarationShape{}, false, nil
	}
	shapes, err := loadDeclarationShapes()
	if err != nil {
		return declarationShape{}, false, err
	}
	shape, found := shapes[kind]
	return shape, found, nil
}

// ValidateDeclarationPayload checks one declaration payload against the pinned
// Apple schema: required keys, wire types, enumerated values, numeric bounds, and
// the text lengths (declaration-text-limits.v1.json) and presence conditions
// (declarationConditions) Apple states in prose. A
// required key counts only where its dictionary is present and Apple offers the
// key on the target. Optional keys and free-form dictionaries stay open, and a
// recursive key is checked at every depth.
//
// A nested key the schema does not describe is refused for closed types;
// elsewhere it is left to the nested-key rules. serverKeys
// names top-level keys the server adds later, so their absence is no refusal.
// Numeric token integrity is checked by ValidateProductivityRawNumbers at the
// raw save and reassignment boundary; a float64 map cannot establish it.
func ValidateDeclarationPayload(kind string, payload map[string]any, target Target, serverKeys ...string) error {
	shape, found, err := declarationShapeFor(kind)
	if err != nil || !found {
		return err
	}
	textLimits, err := loadDeclarationTextLimits()
	if err != nil {
		return err
	}
	walk := payloadWalk{kind: kind, shape: shape, target: target, closed: closedPayloadType(kind), serverKeys: serverKeys, textLimits: textLimits[kind]}
	return walk.object("", "", payload)
}

// closedPayloadType reports whether a nested key the schema does not describe
// refuses the payload. Widening this set is a separate, reviewed change.
func closedPayloadType(kind string) bool {
	// Organisation Information has closed dictionaries, unlike the Properties
	// wildcard. Match wire keys at their own object level: a literal dotted
	// key is not the nested field the flattened schema path describes.
	if kind == "com.apple.management.organization-info" {
		return true
	}
	switch strings.TrimPrefix(kind, "com.apple.configuration.") {
	case "battery.settings", "intelligence.settings", "external-intelligence.settings", "siri.settings", "keyboard.settings", "safari.settings", "safari.bookmarks", "safari.extensions.settings", "screensharing.connection", "screensharing.connection.group", "screensharing.host.settings", "content-cache.settings", "migration-assistant.settings", "math.settings", "accessibility.settings":
		return true
	}
	return false
}

type payloadWalk struct {
	kind       string
	shape      declarationShape
	target     Target
	closed     bool
	serverKeys []string
	// textLimits is the most characters a generated key path may hold.
	textLimits map[string]int
}

func joinKeyPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

func (walk payloadWalk) object(path, keyPath string, values map[string]any) error {
	known := map[string]BuilderField{}
	var wildcard *BuilderField
	for _, field := range walk.shape.below(path) {
		switch {
		case field.ArrayItem:
		case field.WireKey == "ANY":
			wildcardField := field
			wildcard = &wildcardField
		default:
			known[field.WireKey] = field
		}
	}
	// Sorted, so a payload with several faults always names the same one.
	for _, key := range sortedKeys(known) {
		field := known[key]
		if _, present := values[key]; present || !field.Required || (path == "" && slices.Contains(walk.serverKeys, key)) {
			continue
		}
		if ValidateKey(FamilyDeclaration, walk.kind, field.Path, walk.target) != nil {
			continue // Apple does not offer the key on this target.
		}
		return &PayloadError{Path: field.Path, KeyPath: joinKeyPath(keyPath, key), Reason: PayloadKeyRequired}
	}
	for _, key := range sortedKeys(values) {
		field, described := known[key]
		child := joinKeyPath(keyPath, key)
		if !described {
			if wildcard == nil {
				if walk.closed {
					return &PayloadError{Path: path, KeyPath: child, Reason: PayloadKeyUnknown}
				}
				continue
			}
			field = *wildcard
		}
		if err := walk.value(field, child, values[key]); err != nil {
			return err
		}
	}
	return walk.conditions(path, keyPath, values)
}

func (walk payloadWalk) value(field BuilderField, keyPath string, raw any) error {
	if walk.closed {
		if err := ValidateKey(FamilyDeclaration, walk.kind, field.Path, walk.target); err != nil {
			return err
		}
	}
	refuse := func(reason string) error {
		return &PayloadError{Path: field.Path, KeyPath: keyPath, Reason: reason}
	}
	scalar := ""
	switch field.ValueType {
	case "any":
		return nil
	case "dictionary":
		values, ok := raw.(map[string]any)
		if !ok || values == nil {
			return refuse(PayloadValueType)
		}
		return walk.object(field.Path, keyPath, values)
	case "array":
		entries, ok := raw.([]any)
		if !ok || entries == nil {
			return refuse(PayloadValueType)
		}
		item, described := walk.shape.item(field.Path)
		if !described {
			if len(entries) > 0 {
				return refuse(PayloadValueRefused)
			}
			return nil
		}
		for position, entry := range entries {
			if err := walk.value(item, joinKeyPath(keyPath, strconv.Itoa(position)), entry); err != nil {
				return err
			}
		}
		return nil
	case "boolean":
		value, ok := raw.(bool)
		if !ok {
			return refuse(PayloadValueType)
		}
		scalar = strconv.FormatBool(value)
	case "integer", "real":
		value, ok := raw.(float64)
		if !ok || math.IsNaN(value) || math.IsInf(value, 0) || (field.ValueType == "integer" && math.Trunc(value) != value) {
			return refuse(PayloadValueType)
		}
		within, err := withinBounds(field, value)
		if err != nil {
			return err
		}
		if !within {
			return refuse(PayloadValueRefused)
		}
		scalar = strconv.FormatFloat(value, 'f', -1, 64)
	case "string", "date", "data":
		value, ok := raw.(string)
		if !ok {
			return refuse(PayloadValueType)
		}
		scalar = value
		switch field.ValueType {
		case "date":
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				return refuse(PayloadValueRefused)
			}
		case "data":
			decoded, err := base64.StdEncoding.DecodeString(value)
			if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
				return refuse(PayloadValueRefused)
			}
		}
		// Apple counts characters without saying which unit. Code points are the
		// reading that refuses least.
		if limit, limited := walk.textLimits[field.Path]; limited && utf8.RuneCountInString(value) > limit {
			return refuse(PayloadValueRefused)
		}
		// A required string left blank is as absent as a missing one. A required
		// element of an array or an arbitrary key is only described, not demanded.
		if field.Required && !field.ArrayItem && field.WireKey != "ANY" && strings.TrimSpace(value) == "" {
			return refuse(PayloadKeyRequired)
		}
	default:
		return fmt.Errorf("declaration field %s has an unknown generated type", field.Path)
	}
	if err := ValidateDeclarationChoice(walk.kind, field, scalar, walk.target); err != nil {
		return refuse(PayloadValueRefused)
	}
	return nil
}

// withinBounds reports whether a number is inside the key's generated bounds. The
// key's own documented default is always legal: Apple gives one key a default
// outside its range, the 0 that turns content caching's declarative status off.
func withinBounds(field BuilderField, value float64) (bool, error) {
	if fallback, err := strconv.ParseFloat(field.Default, 64); err == nil && value == fallback {
		return true, nil
	}
	for _, bound := range []struct {
		text    string
		refuses func(limit float64) bool
	}{
		{field.Minimum, func(limit float64) bool { return value < limit }},
		{field.Maximum, func(limit float64) bool { return value > limit }},
	} {
		if bound.text == "" {
			continue
		}
		limit, err := strconv.ParseFloat(bound.text, 64)
		if err != nil {
			return false, errors.New("declaration field has an invalid generated bound")
		}
		if bound.refuses(limit) {
			return false, nil
		}
	}
	return true, nil
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (walk payloadWalk) conditions(path, keyPath string, values map[string]any) error {
	// A recursive key is judged by the rules of the ancestor it repeats.
	if target := walk.shape.fields[path].RecursesTo; target != "" {
		path = target
	}
	for _, condition := range declarationConditions[walk.kind] {
		if condition.parent != path {
			continue
		}
		key := condition.refuses(values, walk.target)
		if key == "" {
			continue
		}
		field := joinKeyPath(path, key)
		// Apple cannot ask for a key it does not offer on the target.
		if _, present := values[key]; !present && ValidateKey(FamilyDeclaration, walk.kind, field, walk.target) != nil {
			continue
		}
		return &PayloadError{Path: field, KeyPath: joinKeyPath(keyPath, key), Reason: PayloadCondition}
	}
	return nil
}
