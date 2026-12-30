package packagetaxonomy

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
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
	harness := taxonomyHarness(t)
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
	harness := taxonomyHarness(t)
	owner := seedTaxonomyOwner(ctx, t, harness)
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
	devices := seedTaxonomyInventoryDevices(ctx, t, harness, owner)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages
		(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		SELECT device_id,kind,tap_key,token,observation_id,now(),'{}'
		FROM (VALUES ($1::uuid,'formula','homebrew/core','database-one'), ($2::uuid,'formula','homebrew/core','database-one'),
			($2,'formula','homebrew/core','database-two'), ($3::uuid,'cask','homebrew/cask','chat-client')) AS packages(device_id,kind,tap_key,token)
		JOIN homebrew_inventory_observations USING (device_id)`, devices[0], devices[1], devices[2]); err != nil {
		t.Fatalf("seed installed packages: %v", err)
	}

	items, err := service.List(ctx, "formula", "databases")
	if err != nil {
		t.Fatalf("filter package view by tag: %v", err)
	}
	if len(items) != 2 || items[0].Identity != "homebrew/core/database-one" || items[0].InstalledDevices != 2 || items[1].Identity != "homebrew/core/database-two" || items[1].InstalledDevices != 1 {
		t.Fatalf("database-filtered packages = %#v", items)
	}
	tags, err := service.TagCountsForOwner(ctx, owner)
	if err != nil {
		t.Fatalf("read tag counts: %v", err)
	}
	if want := []TagCount{{Tag: "communication", InstalledDevices: 1}, {Tag: "databases", InstalledDevices: 2}}; !slices.Equal(tags, want) {
		t.Fatalf("installed counts by tag = %#v, want %#v", tags, want)
	}

	explicit, err := service.ExpandPolicyTerms(ctx, PolicyTerms{
		Formulae: PolicyTermSection{Allowed: []string{"homebrew/core/database-two"}},
	}, CategoryPolicyTerms{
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
}

func TestInstalledCountsMatchPackagesReportedWithoutATap(t *testing.T) {
	ctx := context.Background()
	harness := taxonomyHarness(t)
	owner := seedTaxonomyOwner(ctx, t, harness)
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
	devices := seedTaxonomyInventoryDevices(ctx, t, harness, owner)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages
		(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		SELECT device_id,kind,tap_key,token,observation_id,now(),'{}'
		FROM (VALUES ($1::uuid,'formula','','default-database'), ($2::uuid,'formula','','default-database'),
			($2,'cask','','default-chat'), ($3::uuid,'formula','example/tools','tapped-database'),
			($3,'cask','','tapped-database')) AS packages(device_id,kind,tap_key,token)
		JOIN homebrew_inventory_observations USING (device_id)`, devices[0], devices[1], devices[2]); err != nil {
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
	tags, err := service.TagCountsForOwner(ctx, owner)
	if err != nil {
		t.Fatalf("read tag counts: %v", err)
	}
	if want := []TagCount{{Tag: "communication", InstalledDevices: 1}, {Tag: "databases", InstalledDevices: 3}}; !slices.Equal(tags, want) {
		t.Fatalf("installed counts by tag = %#v, want %#v", tags, want)
	}
}

func TestExpansionRejectsEachEmptyKindScopedCategory(t *testing.T) {
	ctx := context.Background()
	service := NewService(taxonomyHarness(t).ApplicationPool())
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
		})
	}
}

func taxonomyHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedTaxonomyOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	db := harness.ApplicationPool()
	userID, err := rolefixture.Create(ctx, db, rolefixture.RoleSpec{Role: "owner"})
	if err != nil {
		t.Fatalf("seed taxonomy owner: %v", err)
	}
	sessionID := uuid.New()
	token := sha256.Sum256([]byte("taxonomy-session-" + sessionID.String()))
	csrf := sha256.Sum256([]byte("taxonomy-csrf-" + sessionID.String()))
	if _, err := db.Exec(ctx, `INSERT INTO sessions
		(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES ($1,$2,'general',$3,$4,now(),now(),'infinity','infinity')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed taxonomy session: %v", err)
	}
	testdb.SignIn(ctx, t, db, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func seedTaxonomyInventoryDevices(ctx context.Context, t *testing.T, harness *testdb.Harness, owner auth.Session) []uuid.UUID {
	t.Helper()
	devices := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	db := harness.MigrationPool()
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		SELECT id,'Taxonomy device ' || id,'test','active',now(),$1,'macos','/opt/homebrew' FROM unnest($2::uuid[]) AS devices(id)`, owner.UserID, devices); err != nil {
		t.Fatalf("seed taxonomy devices: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at)
		SELECT id,sha256(id::text::bytea),'gzip',1,now() FROM unnest($1::uuid[]) AS devices(id)`, devices); err != nil {
		t.Fatalf("seed taxonomy inventory evidence: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO homebrew_inventory_observations
		(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		SELECT device_id,gen_random_uuid(),now(),now(),now(),now(),'test','test',device_id::text,evidence_digest,true,'baseline'
		FROM homebrew_inventory_evidence_descriptors WHERE device_id=ANY($1::uuid[])`, devices); err != nil {
		t.Fatalf("seed taxonomy inventory observations: %v", err)
	}
	return devices
}

func sameStrings(got, want []string) bool {
	return slices.Equal(got, want)
}
