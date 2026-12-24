package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// BuilderFormat is the frozen configuration-builder contract version. The
// shapes below, the generated catalogue and the read routes are pinned by
// golden tests; see docs/design/mdm-configuration-builder.md before changing
// any of them. A shape change is a new format, never an in-place edit.
const BuilderFormat = "brewmdm.mdm-builder/v1"

// Builder families and classes. A profile type always has class "profile";
// a declaration type has the class of its Apple schema directory.
const (
	BuilderFamilyDeclaration = "declaration"
	BuilderFamilyProfile     = "profile"
)

var builderClasses = map[string]map[string]bool{
	BuilderFamilyDeclaration: {"configuration": true, "activation": true, "asset": true, "management": true},
	BuilderFamilyProfile:     {"profile": true},
}

// BuilderSupport is one platform's generated legality metadata, with the same
// member names as every named editor descriptor. Absent metadata is omitted;
// an explicit false is kept. SharedIPadAllowedScopes keeps nil (inherit) apart
// from an explicit empty list (no scopes).
type BuilderSupport struct {
	OS                      string    `json:"OS"`
	Introduced              string    `json:"Introduced,omitempty"`
	Deprecated              string    `json:"Deprecated,omitempty"`
	Removed                 string    `json:"Removed,omitempty"`
	DeviceChannel           *bool     `json:"DeviceChannel,omitempty"`
	UserChannel             *bool     `json:"UserChannel,omitempty"`
	UserEnrollmentMode      string    `json:"UserEnrollmentMode,omitempty"`
	AllowedEnrollments      []string  `json:"AllowedEnrollments,omitempty"`
	AllowedScopes           []string  `json:"AllowedScopes,omitempty"`
	Supervised              *bool     `json:"Supervised,omitempty"`
	RequiresADE             *bool     `json:"RequiresADE,omitempty"`
	SharedIPadMode          string    `json:"SharedIPadMode,omitempty"`
	SharedIPadDeviceChannel *bool     `json:"SharedIPadDeviceChannel,omitempty"`
	SharedIPadUserChannel   *bool     `json:"SharedIPadUserChannel,omitempty"`
	SharedIPadAllowedScopes *[]string `json:"SharedIPadAllowedScopes,omitempty"`
}

// BuilderReplacement is Apple's named declarative successor for a deprecated
// payload or key, present only where Apple's schema text names one in its
// fixed sentence form.
type BuilderReplacement struct {
	PayloadType string `json:"payloadType"`
	Key         string `json:"key,omitempty"`
}

// BuilderField is one generated payload key. Path joins wire keys with "."
// and keeps Apple's structural segments (an ArrayItem field is the element of
// its parent array; an "ANY" segment is an arbitrary dictionary key).
// RecursesTo is set on a key whose value repeats an ancestor: the catalogue
// stops there, and the named ancestor's children describe it at every depth.
type BuilderField struct {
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
	Support     []BuilderSupport    `json:"support"`
	Replacement *BuilderReplacement `json:"replacement,omitempty"`
	RecursesTo  string              `json:"recursesTo,omitempty"`
}

// BuilderType is one authorable schema: a declaration type or a profile
// payload. Schema is the Apple schema file stem and the stable key, because
// several profile schemas share one payload type (com.apple.MCX variants).
type BuilderType struct {
	Family      string              `json:"family"`
	Schema      string              `json:"schema"`
	PayloadType string              `json:"payloadType"`
	Class       string              `json:"class"`
	Group       string              `json:"group"`
	Title       string              `json:"title"`
	Help        string              `json:"help"`
	Support     []BuilderSupport    `json:"support"`
	Replacement *BuilderReplacement `json:"replacement,omitempty"`
	Fields      []BuilderField      `json:"fields"`
}

// BuilderTypeSummary is a picker row: a BuilderType without its fields.
type BuilderTypeSummary struct {
	Family      string              `json:"family"`
	Schema      string              `json:"schema"`
	PayloadType string              `json:"payloadType"`
	Class       string              `json:"class"`
	Group       string              `json:"group"`
	Title       string              `json:"title"`
	Help        string              `json:"help"`
	Support     []BuilderSupport    `json:"support"`
	Replacement *BuilderReplacement `json:"replacement,omitempty"`
	FieldCount  int                 `json:"fieldCount"`
}

// BuilderCatalogue is the picker read: every type in the pinned schema.
type BuilderCatalogue struct {
	Format        string               `json:"format"`
	AppleRevision string               `json:"appleRevision"`
	Types         []BuilderTypeSummary `json:"types"`
}

// BuilderDescriptor is the form read for one type.
type BuilderDescriptor struct {
	Format        string      `json:"format"`
	AppleRevision string      `json:"appleRevision"`
	Type          BuilderType `json:"type"`
}

type builderDocument struct {
	Format        string        `json:"format"`
	AppleRevision string        `json:"appleRevision"`
	Types         []BuilderType `json:"types"`
}

//go:embed builder_catalogue_generated.json
var builderCatalogueJSON []byte

// ErrBuilderCatalogueInvalid means the embedded generated catalogue does not
// match this build's contract; callers must fail closed, never serve a guess.
var ErrBuilderCatalogueInvalid = errors.New("MDM builder catalogue is invalid")

type builderIndex struct {
	document builderDocument
	bySchema map[string]int
}

var loadBuilderIndex = sync.OnceValues(func() (builderIndex, error) {
	return decodeBuilderDocument(builderCatalogueJSON)
})

func decodeBuilderDocument(data []byte) (builderIndex, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document builderDocument
	if err := decoder.Decode(&document); err != nil {
		return builderIndex{}, fmt.Errorf("%w: %w", ErrBuilderCatalogueInvalid, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return builderIndex{}, fmt.Errorf("%w: trailing data", ErrBuilderCatalogueInvalid)
	}
	if document.Format != BuilderFormat || document.AppleRevision != AppleDeviceManagementRevision || len(document.Types) == 0 {
		return builderIndex{}, fmt.Errorf("%w: format %q revision %q", ErrBuilderCatalogueInvalid, document.Format, document.AppleRevision)
	}
	index := builderIndex{document: document, bySchema: make(map[string]int, len(document.Types))}
	for position, entry := range document.Types {
		key := builderKey(entry.Family, entry.Schema)
		if !builderClasses[entry.Family][entry.Class] || entry.Schema == "" || entry.PayloadType == "" || strings.TrimSpace(entry.Group) == "" || entry.Group != strings.TrimSpace(entry.Group) || entry.Fields == nil || entry.Support == nil {
			return builderIndex{}, fmt.Errorf("%w: type %s/%s", ErrBuilderCatalogueInvalid, entry.Family, entry.Schema)
		}
		if _, duplicate := index.bySchema[key]; duplicate {
			return builderIndex{}, fmt.Errorf("%w: duplicate %s/%s", ErrBuilderCatalogueInvalid, entry.Family, entry.Schema)
		}
		index.bySchema[key] = position
		containers := map[string]string{}
		for _, field := range entry.Fields {
			if field.ValueType == "dictionary" || field.ValueType == "array" {
				containers[field.Path] = field.ValueType
			}
		}
		for fieldIndex, field := range entry.Fields {
			if field.RecursesTo != "" && (containers[field.RecursesTo] != field.ValueType || !strings.HasPrefix(field.Path, field.RecursesTo+".")) {
				return builderIndex{}, fmt.Errorf("%w: recursive field %s/%s %q", ErrBuilderCatalogueInvalid, entry.Family, entry.Schema, field.Path)
			}
			if field.Path == "" || field.WireKey == "" || field.ValueType == "" || field.Support == nil || (fieldIndex > 0 && entry.Fields[fieldIndex-1].Path >= field.Path) {
				return builderIndex{}, fmt.Errorf("%w: field %s/%s %q", ErrBuilderCatalogueInvalid, entry.Family, entry.Schema, field.Path)
			}
		}
	}
	return index, nil
}

func builderKey(family, schema string) string { return family + "\x00" + schema }

// LoadBuilderCatalogue returns the picker read for every generated type.
func LoadBuilderCatalogue() (BuilderCatalogue, error) {
	index, err := loadBuilderIndex()
	if err != nil {
		return BuilderCatalogue{}, err
	}
	result := BuilderCatalogue{Format: index.document.Format, AppleRevision: index.document.AppleRevision, Types: make([]BuilderTypeSummary, 0, len(index.document.Types))}
	for _, entry := range index.document.Types {
		result.Types = append(result.Types, BuilderTypeSummary{Family: entry.Family, Schema: entry.Schema, PayloadType: entry.PayloadType, Class: entry.Class, Group: entry.Group, Title: entry.Title, Help: entry.Help, Support: cloneBuilderSupport(entry.Support), Replacement: cloneBuilderReplacement(entry.Replacement), FieldCount: len(entry.Fields)})
	}
	return result, nil
}

// LookupBuilderDescriptor returns the form read for one family and schema.
// found is false for an unknown pair; err is set only when the embedded
// catalogue itself is invalid.
func LookupBuilderDescriptor(family, schema string) (descriptor BuilderDescriptor, found bool, err error) {
	index, err := loadBuilderIndex()
	if err != nil {
		return BuilderDescriptor{}, false, err
	}
	position, ok := index.bySchema[builderKey(family, schema)]
	if !ok {
		return BuilderDescriptor{}, false, nil
	}
	return BuilderDescriptor{Format: index.document.Format, AppleRevision: index.document.AppleRevision, Type: cloneBuilderType(index.document.Types[position])}, true, nil
}

// The loaded catalogue is shared process state; every result is a deep copy
// so a caller cannot change what later reads serve.
func cloneBuilderType(entry BuilderType) BuilderType {
	entry.Support = cloneBuilderSupport(entry.Support)
	entry.Replacement = cloneBuilderReplacement(entry.Replacement)
	fields := make([]BuilderField, len(entry.Fields))
	for index, field := range entry.Fields {
		field.Range = cloneStrings(field.Range)
		field.Support = cloneBuilderSupport(field.Support)
		field.Replacement = cloneBuilderReplacement(field.Replacement)
		fields[index] = field
	}
	entry.Fields = fields
	return entry
}

func cloneBuilderSupport(rows []BuilderSupport) []BuilderSupport {
	if rows == nil {
		return nil
	}
	result := make([]BuilderSupport, len(rows))
	for index, row := range rows {
		row.DeviceChannel = cloneBool(row.DeviceChannel)
		row.UserChannel = cloneBool(row.UserChannel)
		row.Supervised = cloneBool(row.Supervised)
		row.RequiresADE = cloneBool(row.RequiresADE)
		row.SharedIPadDeviceChannel = cloneBool(row.SharedIPadDeviceChannel)
		row.SharedIPadUserChannel = cloneBool(row.SharedIPadUserChannel)
		row.AllowedEnrollments = cloneStrings(row.AllowedEnrollments)
		row.AllowedScopes = cloneStrings(row.AllowedScopes)
		if row.SharedIPadAllowedScopes != nil {
			scopes := append([]string{}, (*row.SharedIPadAllowedScopes)...)
			row.SharedIPadAllowedScopes = &scopes
		}
		result[index] = row
	}
	return result
}

func cloneBuilderReplacement(value *BuilderReplacement) *BuilderReplacement {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string{}, values...)
}
