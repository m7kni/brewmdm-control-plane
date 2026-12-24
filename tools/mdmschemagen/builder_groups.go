package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// builder_groups.json is the reviewed source table behind the configuration
// builder picker's groups. A declaration configuration is placed by its Apple
// schema file stem; every other class (and every profile payload) takes its
// class group. A generated type with no group stops generation, so a schema
// bump is looked at rather than shipped ungrouped. Group names come from the
// frozen picker mock; "Other" is the explicit home of types the mock does not
// place, and it is listed for review.
//
//go:embed builder_groups.json
var builderGroupsSource []byte

// builderClassGroupClasses are the classes placed by class rather than by
// schema. A configuration is always placed by its schema.
var builderClassGroupClasses = []string{"activation", "asset", "management", "profile"}

type builderGroupSource struct {
	ClassGroups         map[string]string   `json:"classGroups"`
	ConfigurationGroups map[string][]string `json:"configurationGroups"`
}

type builderGroups struct {
	byClass         map[string]string
	byConfiguration map[string]string
}

var defaultBuilderGroups = sync.OnceValues(func() (builderGroups, error) {
	return parseBuilderGroups(builderGroupsSource)
})

func parseBuilderGroups(data []byte) (builderGroups, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var source builderGroupSource
	if err := decoder.Decode(&source); err != nil {
		return builderGroups{}, fmt.Errorf("builder groups: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return builderGroups{}, errors.New("builder groups: trailing data")
	}
	groups := builderGroups{byClass: map[string]string{}, byConfiguration: map[string]string{}}
	for _, class := range builderClassGroupClasses {
		name := source.ClassGroups[class]
		if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
			return builderGroups{}, fmt.Errorf("builder groups: class %q needs a group name", class)
		}
		groups.byClass[class] = name
	}
	if len(source.ClassGroups) != len(builderClassGroupClasses) {
		return builderGroups{}, errors.New("builder groups: classGroups lists a class that is placed by schema or unknown")
	}
	classNames := map[string]bool{}
	for _, name := range groups.byClass {
		classNames[name] = true
	}
	for name, schemas := range source.ConfigurationGroups {
		if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) || len(schemas) == 0 {
			return builderGroups{}, fmt.Errorf("builder groups: configuration group %q is unnamed or empty", name)
		}
		if classNames[name] {
			return builderGroups{}, fmt.Errorf("builder groups: configuration group %q reuses a class group name", name)
		}
		for _, schema := range schemas {
			if schema == "" {
				return builderGroups{}, fmt.Errorf("builder groups: group %q has an empty schema", name)
			}
			if previous, duplicate := groups.byConfiguration[schema]; duplicate {
				return builderGroups{}, fmt.Errorf("builder groups: configuration %q is in both %q and %q", schema, previous, name)
			}
			groups.byConfiguration[schema] = name
		}
	}
	return groups, nil
}

// groupFor returns the picker group of one generated type.
func (groups builderGroups) groupFor(class, schema string) (string, error) {
	if class == "configuration" {
		if name, ok := groups.byConfiguration[schema]; ok {
			return name, nil
		}
		return "", fmt.Errorf("builder catalogue: configuration %q has no picker group; add it to tools/mdmschemagen/builder_groups.json (use \"Other\" if the picker mock does not place it)", schema)
	}
	if name, ok := groups.byClass[class]; ok {
		return name, nil
	}
	return "", fmt.Errorf("builder catalogue: class %q of %q has no picker group", class, schema)
}

// checkNoStaleRows fails when the source table names a configuration the
// pinned schema no longer generates, so a removed type cannot linger.
func (groups builderGroups) checkNoStaleRows(catalogue builderCatalogue) error {
	present := map[string]bool{}
	for _, entry := range catalogue.Types {
		if entry.Family == "declaration" && entry.Class == "configuration" {
			present[entry.Schema] = true
		}
	}
	var stale []string
	for schema := range groups.byConfiguration {
		if !present[schema] {
			stale = append(stale, schema)
		}
	}
	if len(stale) > 0 {
		sort.Strings(stale)
		return fmt.Errorf("builder groups: rows for configurations the pinned schema does not generate: %s", strings.Join(stale, ", "))
	}
	return nil
}
