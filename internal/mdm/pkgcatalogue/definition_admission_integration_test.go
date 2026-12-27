package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

const definitionRoot = "/Library/Example/Definitions/"

// reviewDefinitions gives the service a synthetic review and returns the
// payload entries that install exactly it.
func reviewDefinitions(f fixture) (thirdpartypatcher.DefinitionPayload, []flatpkgtest.PayloadEntry) {
	review, entries := syntheticDefinitionTree("example")
	f.service.SetDefinitionSourceForTest(review)
	return review, entries
}

func syntheticDefinitionTree(labels ...string) (thirdpartypatcher.DefinitionPayload, []flatpkgtest.PayloadEntry) {
	review := thirdpartypatcher.DefinitionPayload{Source: "https://example.test/source/", Root: definitionRoot, CanonicalLabel: labels[0]}
	var entries []flatpkgtest.PayloadEntry
	for _, directory := range []string{"./Library", "./Library/Example", "./Library/Example/Definitions", "./Library/Example/Definitions/fragments", "./Library/Example/Definitions/fragments/labels"} {
		entries = append(entries, flatpkgtest.PayloadEntry{Name: directory, Mode: 0o040755})
	}
	paths := []string{"Installomator.sh", "fragments/functions.sh"}
	for _, label := range labels {
		paths = append(paths, "fragments/labels/"+label+".sh")
	}
	for _, path := range paths {
		data := []byte("# inert fixture for " + path + "\n")
		digest := sha256.Sum256(data)
		review.Files = append(review.Files, thirdpartypatcher.DefinitionFile{Path: path, Size: len(data), SHA256: hex.EncodeToString(digest[:])})
		entries = append(entries, flatpkgtest.PayloadEntry{Name: "." + definitionRoot + path, Mode: 0o755, Data: data})
	}
	return review, entries
}

func (f fixture) definitionsPackage(t *testing.T, signer, version string, entries []flatpkgtest.PayloadEntry) []byte {
	t.Helper()
	return f.build(t, signer, func(p *flatpkgtest.Package) {
		p.Identifier, p.Version, p.OmitBundle, p.Payload = definitionInstallerID, version, true, flatpkgtest.FilesPayload(entries...)
	})
}

func TestSharedDefinitionPackageAdmissionRequiresItsOwnReview(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	legacy, _ := syntheticDefinitionTree("audacity3")
	shared, entries := syntheticDefinitionTree("audacity3", "firefoxpkg", "googlechromepkg", "microsoftedge", "nextcloud")
	raw := f.definitionsPackage(t, "trusted", "2.0", entries)
	admit := func() (pkgcatalogue.DefinitionsPackage, bool, error) {
		return f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil)
	}
	f.service.SetDefinitionSourceForTest(legacy)
	var refused pkgcatalogue.RefusedError
	if _, _, err := admit(); !errors.As(err, &refused) || refused.Reason != "target" {
		t.Fatalf("single-label review should refuse the shared package: %v", err)
	}
	// Only the inert fixture gets the expanded review, never the live service.
	f.service.SetDefinitionSourceForTest(shared)
	got, created, err := admit()
	if err != nil || !created || !got.Current || got.Approval != nil {
		t.Fatalf("shared admission = %+v created=%t, %v", got, created, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE id=$1 AND approved_at IS NULL
 AND definition_files @> $2::jsonb AND jsonb_array_length(definition_files)=7`, uuid.MustParse(got.RevisionID), shared.FileMatch()); n != 1 {
		t.Fatal("shared revision does not hold exactly the unapproved reviewed tree")
	}
	f.service.SetDefinitionSourceForTest(legacy)
	listed, err := f.service.ReadDefinitions(f.ctx, f.auditor)
	if err != nil || len(listed.Packages) != 1 || listed.Packages[0].RevisionID != got.RevisionID || listed.Packages[0].Current {
		t.Fatalf("legacy review after shared admission: %+v, %v", listed, err)
	}
}

func TestDefinitionsPackageIsAdmittedThenApproved(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	review, entries := reviewDefinitions(f)
	raw := f.definitionsPackage(t, "trusted", "1.0", entries)
	digest := sha256.Sum256(raw)

	if _, _, err := f.service.AdmitDefinitions(f.ctx, f.auditor, bytes.NewReader(raw), int64(len(raw)), nil); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor upload = %v, want ErrForbidden", err)
	}
	admitted, created, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), &digest)
	if err != nil || !created {
		t.Fatalf("admit = %v created=%t", err, created)
	}
	if admitted.InstallerIdentifier != definitionInstallerID || admitted.InstallerVersion != "1.0" || admitted.PublisherTeamID != flatpkgtest.DefaultTeam ||
		admitted.PackageSHA256 != hex.EncodeToString(digest[:]) || admitted.PackageSize != int64(len(raw)) || admitted.Approval != nil || !admitted.Current {
		t.Fatalf("admitted = %+v", admitted)
	}
	if replay, again, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil); err != nil || again || replay.RevisionID != admitted.RevisionID {
		t.Fatalf("replay = %+v created=%t, %v", replay, again, err)
	}
	item, revision := uuid.MustParse(admitted.ItemID), uuid.MustParse(admitted.RevisionID)
	// These are the conditions a new assignment needs to select the package.
	selectable := func() int {
		return f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE r.id=$1 AND i.delivery_route='definitions' AND r.approved_at IS NOT NULL AND r.source_url IS NULL AND r.target_version IS NULL
 AND r.definition_files @> $2::jsonb AND jsonb_array_length(r.definition_files)=3`, revision, review.FileMatch())
	}
	if selectable() != 0 {
		t.Fatal("an unapproved package can already be sent")
	}

	wrong := sha256.Sum256([]byte("other"))
	if _, err := f.service.ApproveDefinitions(f.ctx, f.owner, item, revision, wrong); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("approval of another digest = %v, want ErrConflict", err)
	}
	if _, err := f.service.ApproveDefinitions(f.ctx, f.auditor, item, revision, digest); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor approval = %v, want ErrForbidden", err)
	}
	for range 2 { // The second approval changes and records nothing.
		approved, err := f.service.ApproveDefinitions(f.ctx, f.owner, item, revision, digest)
		if err != nil || approved.Approval == nil || approved.Approval.ByUserID != f.owner.UserID {
			t.Fatalf("approve = %+v, %v", approved, err)
		}
	}
	if selectable() != 1 {
		t.Fatal("the approved package does not carry the reviewed files")
	}
	for event, want := range map[string]int{"item-created": 1, "revision-admitted": 1, "revision-approved": 1} {
		if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.'||$1::text AND subject_id=$2 AND actor_user_id=$3`, event, item, f.owner.UserID); n != want {
			t.Errorf("%s audits = %d, want %d", event, n, want)
		}
	}

	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.item-created' AND subject_id=$1 AND data->>'deliveryRoute'='definitions' AND NOT data ? 'targetBundleIdentifier'`, item); n != 1 {
		t.Error("the item audit does not say that it is a definitions package")
	}

	listed, err := f.service.ReadDefinitions(f.ctx, f.auditor)
	if err != nil || len(listed.Packages) != 1 || listed.Packages[0].Approval == nil || len(listed.Files) != 3 || listed.Files[0].Path != definitionRoot+"Installomator.sh" {
		t.Fatalf("definitions = %+v, %v", listed, err)
	}
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.auditor)
	if err != nil || len(catalogue.Items) != 0 {
		t.Fatalf("the app catalogue lists the definitions package: %+v, %v", catalogue.Items, err)
	}
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, item, revision, digest); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("promotion through the app catalogue = %v, want ErrNotFound", err)
	}

	// A later review leaves the older package listed but no longer usable.
	review.Files[2].SHA256 = hex.EncodeToString(wrong[:])
	f.service.SetDefinitionSourceForTest(review)
	if listed, err = f.service.ReadDefinitions(f.ctx, f.auditor); err != nil || len(listed.Packages) != 1 || listed.Packages[0].Current {
		t.Fatalf("definitions after a new review = %+v, %v", listed.Packages, err)
	}
}

// A first upload creates the item and its revision in one credential use, which
// holds one resource effect: the item. A later version links its revision.
func TestAgentDefinitionsAdmissionLinksOneResource(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	_, entries := reviewDefinitions(f)
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Fixture writer", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	admit := func(version string) (pkgcatalogue.DefinitionsPackage, uuid.UUID) {
		t.Helper()
		use, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/package-catalogue/definitions")
		if err != nil {
			t.Fatal(err)
		}
		actor := auth.Session{UserID: use.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(use.TokenID), UseID: use.UseID, Capability: authz.SoftwareManage}}
		raw := f.definitionsPackage(t, "trusted", version, entries)
		admitted, created, err := f.service.AdmitDefinitions(auth.WithAdmittedAgent(f.ctx, actor), actor, bytes.NewReader(raw), int64(len(raw)), nil)
		if err != nil || !created {
			t.Fatalf("agent admit %s = %v created=%t", version, err, created)
		}
		return admitted, use.UseID
	}
	linked := func(use uuid.UUID, want string) {
		t.Helper()
		if f.count(t, `SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, use, want) != 1 {
			t.Fatalf("use is not linked to %s", want)
		}
	}
	first, use := admit("1.0")
	linked(use, first.ItemID)
	second, use := admit("2.0")
	linked(use, second.RevisionID)
}

func TestDefinitionsPackageRefusesAnythingButTheReviewedFiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	_, entries := reviewDefinitions(f)
	script := len(entries) - 3
	change := func(mutate func([]flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry {
		return mutate(append([]flatpkgtest.PayloadEntry(nil), entries...))
	}
	tests := []struct {
		name    string
		signer  string
		entries []flatpkgtest.PayloadEntry
		reason  string
	}{
		{"different bytes", "trusted", change(func(e []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry {
			e[script].Data = append([]byte("!"), e[script].Data[1:]...)
			return e
		}), "target"},
		{"a missing file", "trusted", change(func(e []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry { return e[:len(e)-2] }), "target"},
		{"an extra label", "trusted", change(func(e []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry {
			return append(e, flatpkgtest.PayloadEntry{Name: "." + definitionRoot + "fragments/labels/other.sh", Mode: 0o644})
		}), "target"},
		{"a script that cannot run", "trusted", change(func(e []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry {
			e[script].Mode = 0o644
			return e
		}), "target"},
		{"another group", "trusted", change(func(e []flatpkgtest.PayloadEntry) []flatpkgtest.PayloadEntry {
			e[script].GID = 80
			return e
		}), "target"},
		{"an untrusted signer", "untrusted", entries, "trust"},
	}
	refuse := func(name, signer, version string, entries []flatpkgtest.PayloadEntry, reason string) {
		t.Helper()
		raw := f.definitionsPackage(t, signer, version, entries)
		_, _, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil)
		var refused pkgcatalogue.RefusedError
		if !errors.As(err, &refused) || refused.Reason != reason {
			t.Errorf("%s = %v, want refusal %q", name, err, reason)
		}
	}
	for _, test := range tests {
		refuse(test.name, test.signer, "1.0", test.entries, test.reason)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_items`); n != 0 || len(f.objects(t)) != 0 {
		t.Fatalf("refusals left %d items and objects %v", n, f.objects(t))
	}

	// Once the package has an item, a refusal is recorded against it.
	raw := f.definitionsPackage(t, "trusted", "1.0", entries)
	admitted, _, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	refuse("a later version with different bytes", "trusted", "2.0", tests[0].entries, "target")
	refuse("another trusted publisher", "second", "2.0", entries, "publisher")
	for _, reason := range []string{"target", "publisher"} {
		if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND subject_id=$1 AND data->>'reason'=$2`, admitted.ItemID, reason); n != 1 {
			t.Errorf("%s refusal audits = %d, want 1", reason, n)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions`); n != 1 {
		t.Fatalf("revisions = %d, want 1", n)
	}
}

func TestDefinitionsPackageCannotTakeAnAppInstallerIdentifier(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	_, entries := reviewDefinitions(f)
	f.item(t)
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Identifier, p.OmitBundle, p.Payload = toolItem.InstallerIdentifier, true, flatpkgtest.FilesPayload(entries...)
	})
	if _, _, err := f.service.AdmitDefinitions(f.ctx, f.owner, bytes.NewReader(raw), int64(len(raw)), nil); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("admit = %v, want ErrConflict", err)
	}
}
