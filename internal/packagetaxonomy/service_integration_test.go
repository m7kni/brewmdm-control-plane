package packagetaxonomy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeriveIsDeterministicAndMetadataBound(t *testing.T) {
	input := PackageMetadata{
		Kind:        "formula",
		TapKey:      "homebrew/core",
		Token:       "database-tool",
		Description: "A relational database client for developers",
		Homepage:    "https://example.test/database-tool",
	}
	first, err := Derive(input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Derive(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0] != "databases" || first[1] != "developer-tools" {
		t.Fatalf("derived tags = %#v, want sorted databases and developer-tools", first)
	}
	if !sameStrings(first, second) {
		t.Fatalf("same metadata derived different tags: %#v then %#v", first, second)
	}

	input.Description = "A web browser with no data-store metadata"
	input.Token = "browser-tool"
	input.Homepage = "https://example.test/browser-tool"
	changed, err := Derive(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 1 || changed[0] != "browsers" {
		t.Fatalf("changed metadata derived %#v, want browsers", changed)
	}
}

func TestPostgresOverridePersistsAcrossAutomaticRefresh(t *testing.T) {
	ctx := context.Background()
	harness := taxonomyHarness(ctx, t)
	service := NewService(harness.ApplicationPool())
	metadata := PackageMetadata{
		Kind:        "formula",
		TapKey:      "homebrew/core",
		Token:       "secure-client",
		Description: "Security administration tool",
		Homepage:    "https://example.test/secure-client",
	}
	if err := service.Upsert(ctx, metadata); err != nil {
		t.Fatalf("persist automatic tags: %v", err)
	}
	if err := service.SetOverride(ctx, Override{
		Package: PackageRef{Kind: metadata.Kind, TapKey: metadata.TapKey, Token: metadata.Token},
		Tags:    []string{"communication"},
	}); err != nil {
		t.Fatalf("persist operator override: %v", err)
	}
	metadata.Description = "Database developer tool"
	if err := service.Upsert(ctx, metadata); err != nil {
		t.Fatalf("refresh automatic tags: %v", err)
	}
	record, err := service.Read(ctx, PackageRef{Kind: metadata.Kind, TapKey: metadata.TapKey, Token: metadata.Token})
	if err != nil {
		t.Fatalf("read package taxonomy: %v", err)
	}
	if got, want := record.AutomaticTags, []string{"databases", "developer-tools"}; !sameStrings(got, want) {
		t.Fatalf("automatic tags = %#v, want %#v", got, want)
	}
	if got, want := record.EffectiveTags, []string{"communication"}; !sameStrings(got, want) {
		t.Fatalf("effective tags = %#v, want persisted operator override %#v", got, want)
	}

	tx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin catalogue replacement: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM package_taxonomy_catalogue WHERE (package_kind,tap_key,token)=($1,$2,$3)`, metadata.Kind, metadata.TapKey, metadata.Token); err != nil {
		t.Fatalf("remove catalogue row during replacement: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO package_taxonomy_catalogue
		(package_kind,tap_key,token,description,upstream_homepage,metadata_digest,derivation_version,automatic_tags,derived_at)
		VALUES($1,$2,$3,$4,$5,decode(repeat('00',32),'hex'),$6,$7,clock_timestamp())`, metadata.Kind, metadata.TapKey, metadata.Token, "Replacement metadata", metadata.Homepage, DerivationVersion, []string{"security"}); err != nil {
		t.Fatalf("recreate catalogue row during replacement: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit catalogue replacement: %v", err)
	}
	replaced, err := service.Read(ctx, PackageRef{Kind: metadata.Kind, TapKey: metadata.TapKey, Token: metadata.Token})
	if err != nil {
		t.Fatalf("read replaced package taxonomy: %v", err)
	}
	if got, want := replaced.EffectiveTags, []string{"communication"}; !sameStrings(got, want) {
		t.Fatalf("effective tags after catalogue replacement = %#v, want retained override %#v", got, want)
	}
}

func TestPostgresTagCountsFiltersAndExpansionStayConcrete(t *testing.T) {
	ctx := context.Background()
	harness := taxonomyHarness(ctx, t)
	service := NewService(harness.ApplicationPool())
	packages := []PackageMetadata{
		{Kind: "formula", TapKey: "homebrew/core", Token: "database-one", Description: "A database client", Homepage: "https://example.test/database-one"},
		{Kind: "formula", TapKey: "homebrew/core", Token: "database-two", Description: "A SQL database", Homepage: "https://example.test/database-two"},
		{Kind: "cask", TapKey: "homebrew/cask", Token: "chat-client", Description: "Communication and messaging client", Homepage: "https://example.test/chat-client"},
	}
	for _, item := range packages {
		if err := service.Upsert(ctx, item); err != nil {
			t.Fatalf("upsert %s: %v", item.Token, err)
		}
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token) VALUES
($1,'formula','homebrew/core','database-one'), ($2,'formula','homebrew/core','database-one'),
($2,'formula','homebrew/core','database-two'), ($3,'cask','homebrew/cask','chat-client')`, uuid.New(), uuid.New(), uuid.New()); err != nil {
		t.Fatalf("seed installed packages: %v", err)
	}

	items, err := service.List(ctx, "formula", "databases")
	if err != nil {
		t.Fatalf("filter package view by tag: %v", err)
	}
	if len(items) != 2 || items[0].Identity != "homebrew/core/database-one" || items[0].InstalledDevices != 2 || items[1].Identity != "homebrew/core/database-two" || items[1].InstalledDevices != 1 {
		t.Fatalf("database-filtered packages = %#v", items)
	}
	tags, err := service.TagCounts(ctx)
	if err != nil {
		t.Fatalf("read tag counts: %v", err)
	}
	if countFor(tags, "databases") != 2 || countFor(tags, "communication") != 1 {
		t.Fatalf("installed counts by tag = %#v", tags)
	}

	explicit, err := service.ExpandPolicyTerms(ctx, PolicyTerms{}, CategoryPolicyTerms{
		Formulae: CategoryTermSection{Allowed: []string{"databases"}},
		Casks:    CategoryTermSection{Required: []string{"communication"}},
	})
	if err != nil {
		t.Fatalf("expand category policy terms: %v", err)
	}
	if got, want := explicit.Formulae.Allowed, []string{"homebrew/core/database-one", "homebrew/core/database-two"}; !sameStrings(got, want) {
		t.Fatalf("formula allowlist expansion = %#v, want concrete identities %#v", got, want)
	}
	if got, want := explicit.Casks.Required, []string{"homebrew/cask/chat-client"}; !sameStrings(got, want) {
		t.Fatalf("cask required expansion = %#v, want concrete identities %#v", got, want)
	}
	catalogue, err := service.ExpandCatalogueEntries(ctx, []CategorySelector{{Kind: "formula", Tag: "databases"}})
	if err != nil {
		t.Fatalf("expand catalogue entry: %v", err)
	}
	if len(catalogue) != 2 || catalogue[0].Identity() != "homebrew/core/database-one" || catalogue[1].Identity() != "homebrew/core/database-two" {
		t.Fatalf("catalogue expansion = %#v", catalogue)
	}
}

func TestInstalledCountsMatchPackagesReportedWithoutATap(t *testing.T) {
	ctx := context.Background()
	harness := taxonomyHarness(ctx, t)
	service := NewService(harness.ApplicationPool())
	for _, item := range []PackageMetadata{
		{Kind: "formula", TapKey: "homebrew/core", Token: "default-database", Description: "A database client", Homepage: "https://example.test/default-database"},
		{Kind: "cask", TapKey: "homebrew/cask", Token: "default-chat", Description: "Communication and messaging client", Homepage: "https://example.test/default-chat"},
		{Kind: "formula", TapKey: "example/tools", Token: "tapped-database", Description: "A database client", Homepage: "https://example.test/tapped-database"},
	} {
		if err := service.Upsert(ctx, item); err != nil {
			t.Fatalf("upsert %s: %v", item.Token, err)
		}
	}
	// Inventory stores an empty tap_key for a package the agent reported without
	// a tap: the default tap (core for formulae, cask for casks).
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token) VALUES
($1,'formula','','default-database'), ($2,'formula','','default-database'), ($2,'cask','','default-chat'), ($3,'formula','example/tools','tapped-database'),
($3,'cask','','tapped-database')`, uuid.New(), uuid.New(), uuid.New()); err != nil {
		t.Fatalf("seed installed packages: %v", err)
	}
	items, err := service.List(ctx, "", "databases")
	if err != nil {
		t.Fatalf("list packages: %v", err)
	}
	counts := map[string]uint64{}
	for _, item := range items {
		counts[item.Identity] = item.InstalledDevices
	}
	if counts["homebrew/core/default-database"] != 2 || counts["example/tools/tapped-database"] != 1 {
		t.Fatalf("package device counts = %#v; want default tap 2 and explicit tap 1", counts)
	}
	tags, err := service.TagCounts(ctx)
	if err != nil {
		t.Fatalf("read tag counts: %v", err)
	}
	if countFor(tags, "databases") != 3 || countFor(tags, "communication") != 1 {
		t.Fatalf("installed counts by tag = %#v; want databases 3 and communication 1", tags)
	}
}

func TestExpansionRejectsEachEmptyKindScopedCategory(t *testing.T) {
	ctx := context.Background()
	service := NewService(taxonomyHarness(ctx, t).ApplicationPool())
	for _, item := range []PackageMetadata{
		{Kind: "formula", TapKey: "homebrew/core", Token: "zeta", Description: "database"},
		{Kind: "formula", TapKey: "homebrew/core", Token: "alpha", Description: "database"},
		{Kind: "cask", TapKey: "homebrew/cask", Token: "chat", Description: "messaging"},
	} {
		if err := service.Upsert(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	for _, tag := range []string{"missing", "communication"} {
		t.Run(tag, func(t *testing.T) {
			_, err := service.ExpandPolicyTerms(ctx, PolicyTerms{Formulae: PolicyTermSection{Allowed: []string{"explicit"}}}, CategoryPolicyTerms{Formulae: CategoryTermSection{Allowed: []string{"databases", tag}}})
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("policy expansion error = %v, want invalid input", err)
			}
			_, err = service.ExpandCatalogueEntries(ctx, []CategorySelector{{Kind: "formula", Tag: "databases"}, {Kind: "formula", Tag: tag}})
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("catalogue expansion error = %v, want invalid input", err)
			}
		})
	}
}

func taxonomyHarness(ctx context.Context, t *testing.T) *testdb.Harness {
	t.Helper()
	harness := testdb.Start(t)
	migration, err := os.ReadFile(filepath.Join("..", "..", "db", "schema", "000000000160_package_taxonomy.sql"))
	if err != nil {
		t.Fatalf("read migration 160: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, string(migration)); err != nil {
		t.Fatalf("apply migration 160: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `CREATE TABLE device_homebrew_inventory_current_packages (
		device_id uuid NOT NULL, kind text NOT NULL, tap_key text NOT NULL, token text NOT NULL
	); GRANT SELECT ON device_homebrew_inventory_current_packages TO brewmdm_app`); err != nil {
		t.Fatalf("create inventory projection fixture: %v", err)
	}
	return harness
}

func sameStrings(got, want []string) bool {
	return slices.Equal(got, want)
}

func countFor(items []TagCount, tag string) uint64 {
	for _, item := range items {
		if item.Tag == tag {
			return item.InstalledDevices
		}
	}
	return 0
}
