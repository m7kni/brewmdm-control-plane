package httpapi

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
)

// Every documented library member exists on the Go contract, and the reverse.
func TestMDMBuilderLibraryOpenAPIMatchesGoContract(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()
	addMDMBuilderOpenAPI(document)
	paths := document["paths"].(map[string]any)
	schemaOf := func(path string) map[string]any {
		get := paths[path].(map[string]any)["get"].(map[string]any)
		responses := get["responses"].(map[string]any)
		statuses := []string{}
		for status := range responses {
			statuses = append(statuses, status)
		}
		sort.Strings(statuses)
		want := []string{"200", "400", "401", "403", "404", "503"}
		if path == mdmBuilderLibraryPath {
			want = []string{"200", "400", "401", "403", "503"}
		}
		if !reflect.DeepEqual(statuses, want) {
			t.Errorf("%s statuses = %v", path, statuses)
		}
		return responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	}
	documented := func(schemaValue map[string]any) []string {
		names := []string{}
		for name := range schemaValue["properties"].(map[string]any) {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	jsonNames := func(value any) []string {
		names := []string{}
		kind := reflect.TypeOf(value)
		for index := 0; index < kind.NumField(); index++ {
			name, _, _ := strings.Cut(kind.Field(index).Tag.Get("json"), ",")
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	property := func(schemaValue map[string]any, name string) map[string]any {
		value := schemaValue["properties"].(map[string]any)[name].(map[string]any)
		if items, ok := value["items"].(map[string]any); ok {
			return items
		}
		return value
	}
	library := schemaOf(mdmBuilderLibraryPath)
	item := property(library, "items")
	revisions := schemaOf(mdmBuilderRevisionsPath)
	profileRevisions := schemaOf(mdmBuilderProfileRevisionsPath)
	diff := schemaOf(mdmBuilderDiffPath)
	dependencies := schemaOf(mdmBuilderDependenciesPath)
	for name, pair := range map[string][2][]string{
		"library":           {documented(library), jsonNames(builderread.Library{})},
		"item":              {documented(item), jsonNames(builderread.LibraryItem{})},
		"targets":           {documented(property(item, "targets")), jsonNames(builderread.LibraryTargets{})},
		"layer":             {documented(property(item, "layerAssignments")), jsonNames(builderread.LayerAssignments{})},
		"revisions":         {documented(revisions), jsonNames(builderread.Revisions{})},
		"revision":          {documented(property(revisions, "revisions")), jsonNames(builderread.Revision{})},
		"profile revisions": {documented(profileRevisions), jsonNames(builderread.ProfileRevisions{})},
		"recorded files":    {documented(property(profileRevisions, "revisions")), jsonNames(builderread.ProfileRevision{})},
		"exact profile":     {documented(property(profileRevisions, "profile")), jsonNames(builderread.ProfileRevision{})},
		"declaration":       {documented(property(revisions, "declaration")), jsonNames(builderread.Declaration{})},
		"diff":              {documented(diff), jsonNames(builderread.Diff{})},
		"change":            {documented(property(diff, "changes")), jsonNames(builderread.Change{})},
		"ref":               {documented(property(diff, "from")), jsonNames(builderread.RevisionRef{})},
		"dependencies":      {documented(dependencies), jsonNames(builderread.Dependencies{})},
		"reference":         {documented(property(dependencies, "activatedBy")), jsonNames(builderread.Reference{})},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s OpenAPI members %v differ from Go contract %v", name, pair[0], pair[1])
		}
	}
}
