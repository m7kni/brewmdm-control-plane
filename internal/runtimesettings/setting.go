// Package runtimesettings owns the persisted runtime settings an Owner edits in
// the console's Settings section. Environment variables carry only what the
// server needs to start; every other setting is a typed definition here with a
// shipped default, read by its handler at the moment it applies.
//
// Adding a setting is one registration (see shipped.go) and one read at the
// place that applies it:
//
//	var ApprovedPublisherTeams = TextList(Shipped, Metadata{Key: "packages.approvedPublisherTeams", ...}, 64, 10, validTeam, nil)
//
//	teams, err := runtimesettings.ApprovedPublisherTeams.Get(ctx, store)
//
// The Owner read and update routes, the audit fact and the console page are
// generic over the registry, so a new setting needs no route, schema or
// console change.
package runtimesettings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"
)

// Kind is the closed set of value shapes a setting may take.
type Kind string

const (
	KindBoolean  Kind = "boolean"
	KindInteger  Kind = "integer"
	KindText     Kind = "text"
	KindTextList Kind = "text-list"
)

// UnitSeconds marks an integer setting measured in whole seconds.
const UnitSeconds = "seconds"

var (
	// ErrUnknownSetting names a key no definition registers.
	ErrUnknownSetting = errors.New("runtime setting is not defined")
	// ErrInvalidValue is a value outside its definition's shape or bounds.
	ErrInvalidValue = errors.New("runtime setting value is invalid")
	// ErrOutOfOrder is a value that is valid alone but would put an ordered pair
	// of settings (see AtMost) in the wrong order.
	ErrOutOfOrder = fmt.Errorf("%w: it conflicts with the setting it is ordered with", ErrInvalidValue)
	// ErrUnavailable is a store that cannot answer.
	ErrUnavailable = errors.New("runtime settings are unavailable")
	// ErrForbidden is an actor without the capability the operation needs.
	ErrForbidden = errors.New("runtime settings operation is forbidden")
	// ErrConflict is an update whose expected revision is no longer current.
	ErrConflict = errors.New("runtime setting changed since it was read")
)

// keyPattern is also the schema's CHECK on runtime_settings.key and on the
// audit fact: two to five dotted lower-camel segments.
var keyPattern = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*){1,4}$`)

// MaximumKeyLength matches the schema's bound on a key.
const MaximumKeyLength = 96

// Metadata is what an Owner reads about a setting. Effect, when set, states
// what changing it affects outside the feature itself; the console confirms
// before turning such a setting off. Scope says who or what a saved value
// covers and Applies when it takes effect; every shipped setting states both.
type Metadata struct {
	Key         string
	Group       string
	GroupLabel  string
	Label       string
	Description string
	Effect      string
	Scope       string
	Applies     string
}

// Definition is the type-erased description of one registered setting.
type Definition struct {
	Metadata
	Kind      Kind
	Unit      string
	Minimum   *int64
	Maximum   *int64
	MaxItems  int
	MaxLength int
	// atMost and atLeast are the partner of an ordered pair: this setting's
	// value never exceeds atMost's and never falls below atLeast's.
	atMost, atLeast *Definition
	strictOrder     bool
	// defaultValue is the canonical JSON of the shipped default.
	defaultValue json.RawMessage
	// canonical validates a candidate value and returns its canonical JSON.
	canonical func(json.RawMessage) (json.RawMessage, error)
}

// Default returns the canonical JSON of the shipped default.
func (definition *Definition) Default() json.RawMessage {
	return slices.Clone(definition.defaultValue)
}

// Canonical validates value against the definition and returns its canonical
// encoding, the only form the store keeps.
func (definition *Definition) Canonical(value json.RawMessage) (json.RawMessage, error) {
	if definition == nil || definition.canonical == nil {
		return nil, ErrUnknownSetting
	}
	return definition.canonical(value)
}

// IsDefault reports whether a canonical value equals the shipped default.
func (definition *Definition) IsDefault(value json.RawMessage) bool {
	return bytes.Equal(value, definition.defaultValue)
}

// Registry is a closed, ordered set of definitions. Registration happens at
// package initialisation; a malformed or duplicate definition panics there, so
// a bad registration cannot ship.
type Registry struct {
	definitions []*Definition
	byKey       map[string]*Definition
}

// NewRegistry returns an empty registry. Production code uses Shipped; tests
// build their own.
func NewRegistry() *Registry { return &Registry{byKey: map[string]*Definition{}} }

// Definitions returns the registered definitions in registration order.
func (registry *Registry) Definitions() []*Definition {
	if registry == nil {
		return nil
	}
	return slices.Clone(registry.definitions)
}

// Lookup returns the definition registered for key.
func (registry *Registry) Lookup(key string) (*Definition, bool) {
	if registry == nil {
		return nil, false
	}
	definition, ok := registry.byKey[key]
	return definition, ok
}

func (registry *Registry) register(definition *Definition) {
	metadata := definition.Metadata
	switch {
	case registry == nil:
		panic("runtimesettings: nil registry")
	case len(metadata.Key) > MaximumKeyLength || !keyPattern.MatchString(metadata.Key):
		panic(fmt.Sprintf("runtimesettings: invalid key %q", metadata.Key))
	case metadata.Group == "" || metadata.GroupLabel == "" || metadata.Label == "" || metadata.Description == "":
		panic(fmt.Sprintf("runtimesettings: %s needs a group, group label, label and description", metadata.Key))
	}
	if _, exists := registry.byKey[metadata.Key]; exists {
		panic(fmt.Sprintf("runtimesettings: duplicate key %q", metadata.Key))
	}
	canonicalDefault, err := definition.canonical(definition.defaultValue)
	if err != nil || !bytes.Equal(canonicalDefault, definition.defaultValue) {
		panic(fmt.Sprintf("runtimesettings: %s default is not a valid canonical value", metadata.Key))
	}
	if _, err := definition.canonical(followsDefaultMarker); err == nil {
		panic(fmt.Sprintf("runtimesettings: %s accepts the stored marker of a reset as a value", metadata.Key))
	}
	registry.definitions = append(registry.definitions, definition)
	registry.byKey[metadata.Key] = definition
}

// AtMost registers that lower's value never exceeds upper's. The store refuses
// an update that would break the order, and GetOrdered reads the pair together.
// A setting belongs to at most one pair. Like any registration, a malformed one
// panics.
func AtMost(registry *Registry, lower, upper Setting[int64]) {
	registerOrder(registry, lower, upper, false)
}

// LessThan orders two settings like AtMost but excludes equality.
func LessThan(registry *Registry, lower, upper Setting[int64]) {
	registerOrder(registry, lower, upper, true)
}

func registerOrder(registry *Registry, lower, upper Setting[int64], strict bool) {
	for _, definition := range []*Definition{lower.definition, upper.definition} {
		if registered, ok := registry.Lookup(definition.Key); !ok || registered != definition {
			panic(fmt.Sprintf("runtimesettings: %s is not registered here", definition.Key))
		}
		if definition.atMost != nil || definition.atLeast != nil {
			panic(fmt.Sprintf("runtimesettings: %s is already in an ordered pair", definition.Key))
		}
	}
	if lower.definition == upper.definition || lower.fallback > upper.fallback || strict && lower.fallback == upper.fallback {
		panic(fmt.Sprintf("runtimesettings: %s cannot be at most %s", lower.Key(), upper.Key()))
	}
	lower.definition.atMost, upper.definition.atLeast = upper.definition, lower.definition
	lower.definition.strictOrder, upper.definition.strictOrder = strict, strict
}

// partner is the other setting of the definition's ordered pair, nil when it
// is in none.
func (definition *Definition) partner() *Definition {
	if definition.atMost != nil {
		return definition.atMost
	}
	return definition.atLeast
}

// orderedWith reports whether the definition's canonical value and its
// partner's are in the pair's order.
func (definition *Definition) orderedWith(value, partner json.RawMessage) bool {
	own, ownErr := strconv.ParseInt(string(value), 10, 64)
	other, otherErr := strconv.ParseInt(string(partner), 10, 64)
	if ownErr != nil || otherErr != nil || definition.strictOrder && own == other {
		return false
	}
	if definition.atMost != nil {
		return own <= other
	}
	return own >= other
}

// GetOrdered returns the effective values of an ordered pair (see AtMost). A
// stored pair out of order, which an update can never leave but a later
// release's bounds can, is ignored: both shipped defaults hold. source must
// answer both keys from one read, so a save between two reads cannot pair one
// setting's old value with the other's new one (Store.ReadInTx).
func GetOrdered(ctx context.Context, source Source, lower, upper Setting[int64]) (int64, int64, error) {
	if lower.definition == nil || upper.definition == nil || lower.definition.atMost != upper.definition {
		return lower.fallback, upper.fallback, ErrUnknownSetting
	}
	low, err := lower.Get(ctx, source)
	if err != nil {
		return lower.fallback, upper.fallback, err
	}
	high, err := upper.Get(ctx, source)
	if err != nil {
		return lower.fallback, upper.fallback, err
	}
	if low > high || lower.definition.strictOrder && low == high {
		return lower.fallback, upper.fallback, nil
	}
	return low, high, nil
}

// Source answers the stored value of a key: found is false when no value is
// stored and the shipped default applies.
type Source interface {
	Lookup(ctx context.Context, key string) (value json.RawMessage, found bool, err error)
}

// Setting is a typed handle on one registered definition.
type Setting[T any] struct {
	definition *Definition
	fallback   T
	decode     func(json.RawMessage) (T, error)
}

// Key is the setting's published key.
func (setting Setting[T]) Key() string { return setting.definition.Key }

// Definition is the setting's type-erased definition.
func (setting Setting[T]) Definition() *Definition { return setting.definition }

// Default is the shipped default.
func (setting Setting[T]) Default() T { return setting.fallback }

// Get returns the effective value: the stored value when one is stored and
// still valid for the definition, otherwise the shipped default. An error
// means the source could not answer; the caller decides whether to skip its
// work or fall back.
func (setting Setting[T]) Get(ctx context.Context, source Source) (T, error) {
	if source == nil || setting.definition == nil {
		return setting.fallback, ErrUnavailable
	}
	raw, found, err := source.Lookup(ctx, setting.definition.Key)
	if err != nil {
		return setting.fallback, ErrUnavailable
	}
	if !found {
		return setting.fallback, nil
	}
	canonical, err := setting.definition.Canonical(raw)
	if err != nil {
		// A stored value a later release no longer accepts is ignored, never
		// applied: the default holds until an Owner saves a valid value.
		return setting.fallback, nil
	}
	value, err := setting.decode(canonical)
	if err != nil {
		return setting.fallback, nil
	}
	return value, nil
}

// GetOrDefault is Get for a caller whose safe behaviour on an unanswered
// source is the shipped default.
func (setting Setting[T]) GetOrDefault(ctx context.Context, source Source) T {
	value, err := setting.Get(ctx, source)
	if err != nil {
		return setting.fallback
	}
	return value
}

func strictUnmarshal(raw json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return ErrInvalidValue
	}
	if decoder.More() {
		return ErrInvalidValue
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) == nil {
		return ErrInvalidValue
	}
	return nil
}

func mustJSON(value any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

// Boolean registers a true/false setting.
func Boolean(registry *Registry, metadata Metadata, fallback bool) Setting[bool] {
	decode := func(raw json.RawMessage) (bool, error) {
		var value any
		if err := strictUnmarshal(raw, &value); err != nil {
			return false, err
		}
		typed, ok := value.(bool)
		if !ok {
			return false, ErrInvalidValue
		}
		return typed, nil
	}
	definition := &Definition{Metadata: metadata, Kind: KindBoolean, defaultValue: mustJSON(fallback)}
	definition.canonical = func(raw json.RawMessage) (json.RawMessage, error) {
		value, err := decode(raw)
		if err != nil {
			return nil, err
		}
		return mustJSON(value), nil
	}
	registry.register(definition)
	return Setting[bool]{definition: definition, fallback: fallback, decode: decode}
}

// Integer registers a whole-number setting within [minimum, maximum]. Unit is
// empty or UnitSeconds.
func Integer(registry *Registry, metadata Metadata, unit string, minimum, maximum, fallback int64) Setting[int64] {
	if minimum > maximum || (unit != "" && unit != UnitSeconds) {
		panic(fmt.Sprintf("runtimesettings: %s has invalid integer bounds or unit", metadata.Key))
	}
	decode := func(raw json.RawMessage) (int64, error) {
		var value any
		if err := strictUnmarshal(raw, &value); err != nil {
			return 0, err
		}
		number, ok := value.(json.Number)
		if !ok {
			return 0, ErrInvalidValue
		}
		parsed, err := number.Int64()
		if err != nil || parsed < minimum || parsed > maximum {
			return 0, ErrInvalidValue
		}
		return parsed, nil
	}
	definition := &Definition{Metadata: metadata, Kind: KindInteger, Unit: unit, Minimum: &minimum, Maximum: &maximum, defaultValue: mustJSON(fallback)}
	definition.canonical = func(raw json.RawMessage) (json.RawMessage, error) {
		value, err := decode(raw)
		if err != nil {
			return nil, err
		}
		return mustJSON(value), nil
	}
	registry.register(definition)
	return Setting[int64]{definition: definition, fallback: fallback, decode: decode}
}

func validText(value string, maxLength int, valid func(string) bool) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= maxLength && (valid == nil || valid(value))
}

// Text registers a single-line text setting. valid, when set, is the
// definition's own acceptance rule beyond length.
func Text(registry *Registry, metadata Metadata, maxLength int, valid func(string) bool, fallback string) Setting[string] {
	return text(registry, metadata, maxLength, valid, false, fallback)
}

// OptionalText registers a single-line text setting an Owner may leave empty,
// which is also its shipped default: the empty value means "not set".
func OptionalText(registry *Registry, metadata Metadata, maxLength int, valid func(string) bool) Setting[string] {
	return text(registry, metadata, maxLength, valid, true, "")
}

func text(registry *Registry, metadata Metadata, maxLength int, valid func(string) bool, optional bool, fallback string) Setting[string] {
	if maxLength <= 0 {
		panic(fmt.Sprintf("runtimesettings: %s needs a positive maximum length", metadata.Key))
	}
	decode := func(raw json.RawMessage) (string, error) {
		var value any
		if err := strictUnmarshal(raw, &value); err != nil {
			return "", err
		}
		text, ok := value.(string)
		if ok && optional && text == "" {
			return text, nil
		}
		if !ok || !validText(text, maxLength, valid) {
			return "", ErrInvalidValue
		}
		return text, nil
	}
	definition := &Definition{Metadata: metadata, Kind: KindText, MaxLength: maxLength, defaultValue: mustJSON(fallback)}
	definition.canonical = func(raw json.RawMessage) (json.RawMessage, error) {
		value, err := decode(raw)
		if err != nil {
			return nil, err
		}
		return mustJSON(value), nil
	}
	registry.register(definition)
	return Setting[string]{definition: definition, fallback: fallback, decode: decode}
}

// TextList registers a list of distinct text entries, kept in the order the
// Owner gave them. An empty list is a valid value.
func TextList(registry *Registry, metadata Metadata, maxItems, maxLength int, valid func(string) bool, fallback []string) Setting[[]string] {
	if maxItems <= 0 || maxLength <= 0 {
		panic(fmt.Sprintf("runtimesettings: %s needs positive item and length bounds", metadata.Key))
	}
	decode := func(raw json.RawMessage) ([]string, error) {
		var value any
		if err := strictUnmarshal(raw, &value); err != nil {
			return nil, err
		}
		items, ok := value.([]any)
		if !ok || len(items) > maxItems {
			return nil, ErrInvalidValue
		}
		out := make([]string, 0, len(items))
		for _, item := range items {
			text, ok := item.(string)
			if !ok || !validText(text, maxLength, valid) || slices.Contains(out, text) {
				return nil, ErrInvalidValue
			}
			out = append(out, text)
		}
		return out, nil
	}
	if fallback == nil {
		fallback = []string{}
	}
	definition := &Definition{Metadata: metadata, Kind: KindTextList, MaxItems: maxItems, MaxLength: maxLength, defaultValue: mustJSON(fallback)}
	definition.canonical = func(raw json.RawMessage) (json.RawMessage, error) {
		value, err := decode(raw)
		if err != nil {
			return nil, err
		}
		return mustJSON(value), nil
	}
	registry.register(definition)
	return Setting[[]string]{definition: definition, fallback: slices.Clone(fallback), decode: decode}
}

// Seconds converts a whole-seconds setting value to a duration.
func Seconds(value int64) time.Duration { return time.Duration(value) * time.Second }

// Static is a fixed Source, for tests and for callers composed without a
// database. Values are encoded as JSON; a nil map stores nothing.
type Static map[string]any

// Lookup implements Source.
func (static Static) Lookup(_ context.Context, key string) (json.RawMessage, bool, error) {
	value, ok := static[key]
	if !ok {
		return nil, false, nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	return encoded, true, nil
}
