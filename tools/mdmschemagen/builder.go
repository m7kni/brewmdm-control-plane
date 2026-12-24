package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// BuilderFormat names the frozen configuration-builder contract. Changing the
// shape of any type below is a new format version, never an in-place edit; see
// docs/design/mdm-configuration-builder.md.
const builderFormat = "brewmdm.mdm-builder/v1"

type builderCatalogue struct {
	Format        string        `json:"format"`
	AppleRevision string        `json:"appleRevision"`
	Types         []builderType `json:"types"`
}

type builderType struct {
	Family      string              `json:"family"`
	Schema      string              `json:"schema"`
	PayloadType string              `json:"payloadType"`
	Class       string              `json:"class"`
	Group       string              `json:"group"`
	Title       string              `json:"title"`
	Help        string              `json:"help"`
	Support     []builderSupport    `json:"support"`
	Replacement *builderReplacement `json:"replacement,omitempty"`
	Fields      []builderField      `json:"fields"`
}

type builderField struct {
	Path        string              `json:"path"`
	WireKey     string              `json:"wireKey"`
	Title       string              `json:"title"`
	Help        string              `json:"help"`
	ValueType   string              `json:"valueType"`
	Required    bool                `json:"required"`
	ArrayItem   bool                `json:"arrayItem,omitempty"`
	Default     string              `json:"default,omitempty"`
	Range       []string            `json:"range,omitempty"`
	Minimum     string              `json:"minimum,omitempty"`
	Maximum     string              `json:"maximum,omitempty"`
	Support     []builderSupport    `json:"support"`
	Replacement *builderReplacement `json:"replacement,omitempty"`
	RecursesTo  string              `json:"recursesTo,omitempty"`
}

// builderSupport keeps the support-row member names every generated editor
// descriptor already uses (they mirror schema.Support), so one console parser
// reads named editors and the builder alike. Absent metadata is omitted rather
// than null; an explicit false is kept.
type builderSupport struct {
	OS                      string   `json:"OS"`
	Introduced              string   `json:"Introduced,omitempty"`
	Deprecated              string   `json:"Deprecated,omitempty"`
	Removed                 string   `json:"Removed,omitempty"`
	DeviceChannel           *bool    `json:"DeviceChannel,omitempty"`
	UserChannel             *bool    `json:"UserChannel,omitempty"`
	UserEnrollmentMode      string   `json:"UserEnrollmentMode,omitempty"`
	AllowedEnrollments      []string `json:"AllowedEnrollments,omitempty"`
	AllowedScopes           []string `json:"AllowedScopes,omitempty"`
	Supervised              *bool    `json:"Supervised,omitempty"`
	RequiresADE             *bool    `json:"RequiresADE,omitempty"`
	SharedIPadMode          string   `json:"SharedIPadMode,omitempty"`
	SharedIPadDeviceChannel *bool    `json:"SharedIPadDeviceChannel,omitempty"`
	SharedIPadUserChannel   *bool    `json:"SharedIPadUserChannel,omitempty"`
	// SharedIPadAllowedScopes distinguishes nil (inherit ordinary scopes) from
	// an explicit empty list (no scopes), so it cannot use omitempty.
	SharedIPadAllowedScopes *[]string `json:"SharedIPadAllowedScopes,omitempty"`
}

// builderReplacement is Apple's own named successor for a deprecated payload
// or key. Only explicit successor sentences are parsed; other wording leaves
// it absent and the help text remains the operator's only source.
type builderReplacement struct {
	PayloadType string `json:"payloadType"`
	Key         string `json:"key,omitempty"`
}

var builderReplacementSentence = regexp.MustCompile("(?:Deprecated|Removed): use (?:the `([A-Za-z0-9]+)` key in )?the declarative management `(com\\.apple\\.[a-z0-9.-]+)` configuration\\.")

var builderLocalReplacementSentence = regexp.MustCompile("Deprecated: use the `([A-Za-z0-9]+)` key\\.")

func payloadClass(current family, root, path string) string {
	switch current.name {
	case "profile":
		return "profile"
	case "declaration":
		relative, err := filepath.Rel(filepath.Join(root, current.directory), path)
		if err != nil {
			return ""
		}
		segment, _, nested := strings.Cut(filepath.ToSlash(relative), "/")
		if !nested {
			return ""
		}
		switch segment {
		case "configurations":
			return "configuration"
		case "activations":
			return "activation"
		case "assets":
			return "asset"
		case "management":
			return "management"
		}
	}
	return ""
}

func builderSupportRows(rules []support) []builderSupport {
	rows := make([]builderSupport, 0, len(rules))
	for _, rule := range rules {
		row := builderSupport{OS: rule.os, Introduced: rule.introduced, Deprecated: rule.deprecated, Removed: rule.removed, DeviceChannel: rule.deviceChannel, UserChannel: rule.userChannel, UserEnrollmentMode: rule.userEnrollment, AllowedEnrollments: rule.allowedEnrollments, AllowedScopes: rule.allowedScopes, Supervised: rule.supervised, RequiresADE: rule.requiresADE, SharedIPadMode: rule.sharedIPadMode, SharedIPadDeviceChannel: rule.sharedIPadDeviceChannel, SharedIPadUserChannel: rule.sharedIPadUserChannel}
		if rule.sharedIPadAllowedScopes != nil {
			scopes := append([]string{}, rule.sharedIPadAllowedScopes...)
			row.SharedIPadAllowedScopes = &scopes
		}
		rows = append(rows, row)
	}
	return rows
}

func builderReplacementFor(help string) *builderReplacement {
	match := builderReplacementSentence.FindStringSubmatch(strings.Join(strings.Fields(help), " "))
	if match == nil {
		return nil
	}
	return &builderReplacement{PayloadType: match[2], Key: match[1]}
}

func builderFieldReplacementFor(candidate item) *builderReplacement {
	if replacement := builderReplacementFor(candidate.content); replacement != nil {
		return replacement
	}
	// A local key successor is interpreted only within its declaration. The
	// catalogue reference check below verifies the named key actually exists.
	if candidate.family.name == "declaration" {
		match := builderLocalReplacementSentence.FindStringSubmatch(strings.Join(strings.Fields(candidate.content), " "))
		if match != nil {
			return &builderReplacement{PayloadType: candidate.name, Key: match[1]}
		}
	}
	return nil
}

// builderCatalogueFor returns every declaration and profile payload type in
// the pinned schema, with every key, in a deterministic order. It never
// filters by product policy: what may be saved or sent is decided by the
// server's save routes and schema.ValidateKey.
func builderCatalogueFor(revision string, items []item) (builderCatalogue, error) {
	groups, err := defaultBuilderGroups()
	if err != nil {
		return builderCatalogue{}, err
	}
	return builderCatalogueWithGroups(revision, items, groups)
}

func builderCatalogueWithGroups(revision string, items []item, groups builderGroups) (builderCatalogue, error) {
	catalogue := builderCatalogue{Format: builderFormat, AppleRevision: revision, Types: []builderType{}}
	index := map[string]int{}
	arrays := map[string]bool{}
	subkeys := map[string]*yaml.Node{}
	for _, candidate := range items {
		if candidate.family.name != "declaration" && candidate.family.name != "profile" {
			continue
		}
		key := candidate.family.name + "\x00" + candidate.source
		if candidate.path == "" {
			if candidate.class == "" {
				// The declaration base schema is not an authorable type.
				continue
			}
			if _, exists := index[key]; exists || candidate.source == "" {
				return builderCatalogue{}, fmt.Errorf("builder catalogue: duplicate or unnamed %s schema %q", candidate.family.name, candidate.source)
			}
			group, err := groups.groupFor(candidate.class, candidate.source)
			if err != nil {
				return builderCatalogue{}, err
			}
			index[key] = len(catalogue.Types)
			catalogue.Types = append(catalogue.Types, builderType{Family: candidate.family.name, Schema: candidate.source, PayloadType: candidate.name, Class: candidate.class, Group: group, Title: candidate.title, Help: candidate.content, Support: builderSupportRows(candidate.support), Replacement: builderReplacementFor(candidate.content), Fields: []builderField{}})
			continue
		}
		if normaliseEditorType(candidate.valueType) == "array" {
			arrays[key+"\x00"+candidate.path] = true
		}
		if candidate.subkeys != nil {
			subkeys[key+"\x00"+candidate.path] = candidate.subkeys
		}
	}
	for _, candidate := range items {
		if candidate.path == "" || (candidate.family.name != "declaration" && candidate.family.name != "profile") {
			continue
		}
		key := candidate.family.name + "\x00" + candidate.source
		position, ok := index[key]
		if !ok {
			continue
		}
		if candidate.path == "response" || strings.HasPrefix(candidate.path, "response.") {
			return builderCatalogue{}, fmt.Errorf("builder catalogue: %s %s has response keys", candidate.family.name, candidate.name)
		}
		title := candidate.title
		if title == "" {
			title = candidate.wireName
		}
		field := builderField{Path: candidate.path, WireKey: candidate.wireName, Title: title, Help: candidate.content, ValueType: normaliseEditorType(candidate.valueType), Required: candidate.presence == "required", Default: candidate.defaultValue, Range: candidate.rangeList, Minimum: candidate.minimum, Maximum: candidate.maximum, Support: builderSupportRows(candidate.support), Replacement: builderFieldReplacementFor(candidate)}
		if parent := strings.LastIndex(candidate.path, "."); parent >= 0 && arrays[key+"\x00"+candidate.path[:parent]] {
			field.ArrayItem = true
		}
		field.RecursesTo = recursionTarget(key, candidate, subkeys)
		catalogue.Types[position].Fields = append(catalogue.Types[position].Fields, field)
	}
	if len(catalogue.Types) == 0 {
		return builderCatalogue{}, errors.New("builder catalogue requires pinned declaration and profile payloads")
	}
	sort.Slice(catalogue.Types, func(i, j int) bool {
		left, right := catalogue.Types[i], catalogue.Types[j]
		if left.Family != right.Family {
			return left.Family < right.Family
		}
		return left.Schema < right.Schema
	})
	declarations := map[string]map[string]bool{}
	for _, entry := range catalogue.Types {
		sort.SliceStable(entry.Fields, func(i, j int) bool { return entry.Fields[i].Path < entry.Fields[j].Path })
		if entry.Family == "declaration" {
			keys := map[string]bool{}
			for _, field := range entry.Fields {
				keys[field.Path] = true
			}
			declarations[entry.PayloadType] = keys
		}
	}
	// A named successor must exist in the same pinned schema; a dangling name
	// stops generation so a schema bump is looked at rather than shipped.
	check := func(owner string, replacement *builderReplacement) error {
		if replacement == nil {
			return nil
		}
		keys, ok := declarations[replacement.PayloadType]
		if !ok || (replacement.Key != "" && !keys[replacement.Key]) {
			return fmt.Errorf("builder catalogue: %s names missing successor %s %s", owner, replacement.PayloadType, replacement.Key)
		}
		return nil
	}
	for _, entry := range catalogue.Types {
		if err := check(entry.PayloadType, entry.Replacement); err != nil {
			return builderCatalogue{}, err
		}
		for _, field := range entry.Fields {
			if err := check(entry.PayloadType+" "+field.Path, field.Replacement); err != nil {
				return builderCatalogue{}, err
			}
		}
	}
	return catalogue, nil
}

// recursionTarget returns the path of the nearest ancestor whose subkeys this
// key repeats, or "" when the key is not recursive. The generator stops
// descending there, so the ancestor's own children describe the value.
func recursionTarget(key string, candidate item, subkeys map[string]*yaml.Node) string {
	if candidate.subkeys == nil {
		return ""
	}
	for path := candidate.path; ; {
		parent := strings.LastIndex(path, ".")
		if parent < 0 {
			return ""
		}
		path = path[:parent]
		if subkeys[key+"\x00"+path] == candidate.subkeys {
			return path
		}
	}
}

func renderBuilderCatalogue(revision string, items []item) ([]byte, error) {
	catalogue, err := builderCatalogueFor(revision, items)
	if err != nil {
		return nil, err
	}
	return encodeBuilderCatalogue(catalogue)
}

func encodeBuilderCatalogue(catalogue builderCatalogue) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	// One member per line keeps a schema bump reviewable as a line diff.
	encoder.SetIndent("", " ")
	if err := encoder.Encode(catalogue); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func writeBuilderCatalogue(revision string, items []item, output string) error {
	catalogue, err := builderCatalogueFor(revision, items)
	if err != nil {
		return err
	}
	// The full generation also refuses table rows for types the pinned schema
	// no longer has; fixture catalogues in tests are partial and skip this.
	groups, err := defaultBuilderGroups()
	if err != nil {
		return err
	}
	if err := groups.checkNoStaleRows(catalogue); err != nil {
		return err
	}
	content, err := encodeBuilderCatalogue(catalogue)
	if err != nil {
		return err
	}
	// #nosec G306 -- generated embedded data uses ordinary repository permissions.
	return os.WriteFile(output, content, 0o644)
}
