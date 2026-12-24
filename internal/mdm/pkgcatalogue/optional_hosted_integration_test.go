package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

func TestOptionalHostedPackageFollowsExactPublication(t *testing.T) {
	t.Parallel()
	f, clock := newHostedFixture(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	enrolment := f.mac(t, 8191)
	f.setOptionalMacVersion(t, enrolment, "26.4")
	other := f.mac(t, 8191)
	pool := f.h.MigrationPool()
	var generation, otherGeneration uuid.UUID
	for id, out := range map[uuid.UUID]*uuid.UUID{enrolment: &generation, other: &otherGeneration} {
		if err := pool.QueryRow(f.ctx, `SELECT d.authentication_generation FROM mdm_devices d JOIN mdm_enrolments e USING (device_channel_id) WHERE e.id=$1`, id).Scan(out); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal("could not update synthetic publication state")
		}
	}
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id, enabled_by) VALUES ($1, 'synthetic fixture')`, enrolment)
	seed := func(class, kind, name, body string) (assignment, declaration, revision uuid.UUID) {
		t.Helper()
		assignment, declaration, revision = uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_declarations(id, declaration_class, declaration_type, identifier) VALUES ($1,$2,$3,$4)`, declaration, class, kind, name)
		exec(`INSERT INTO mdm_declaration_revisions(id, declaration_id, payload) VALUES ($1,$2,$3::jsonb)`, revision, declaration, body)
		exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
		exec(`INSERT INTO mdm_declaration_assignments(id, declaration_id, enrolment_id) VALUES ($1,$2,$3)`, assignment, declaration, enrolment)
		return assignment, declaration, revision
	}
	_, device := f.silentMac(t, enrolment)
	group := f.groupOf(t, enrolment)
	exec(`DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1`, group)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, device)
	f.recordAgentBinding(t, enrolment, device)
	offer := f.offer(t, group, pkgcatalogue.ApprovalNotRequired)
	offerID := uuid.MustParse(offer.ID)
	reference := pkgcatalogue.OptionalPackageManifestReference(offerID)
	payload := `{"ManifestURL":"` + reference + `","InstallBehavior":{"Install":"Optional"}}`
	configuration, _, configurationRevision := seed("configuration", "com.apple.configuration.package", "example.catalogue.optional", payload)
	activation, activationDeclaration, activationRevision := seed("activation", "com.apple.activation.simple", "example.catalogue.optional.activation", `{"StandardConfigurations":["example.catalogue.optional"]}`)
	publication := pkgcatalogue.OptionalPackagePublication{
		ConfigurationAssignment: configuration, ConfigurationRevision: configurationRevision,
		ActivationAssignment: activation, ActivationRevision: activationRevision, Offer: offerID,
	}
	issue := func(e, g uuid.UUID, p pkgcatalogue.OptionalPackagePublication) (string, error) {
		t.Helper()
		var signed string
		err := storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			signed, err = f.service.OptionalPackageManifestURL(f.ctx, tx, e, g, p)
			return err
		})
		return signed, err
	}
	for _, target := range []struct{ enrolment, generation uuid.UUID }{{other, otherGeneration}, {enrolment, otherGeneration}} {
		if signed, err := issue(target.enrolment, target.generation, publication); signed != "" || !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Fatal("issued optional package authority to the wrong authenticated instalment")
		}
	}
	manifestURL, err := issue(enrolment, generation, publication)
	if err != nil {
		t.Fatalf("could not issue optional package authority through a verified agent-made binding: %v", err)
	}
	fetched := func(signed string) (string, []byte) {
		t.Helper()
		var manifest struct {
			Items []struct {
				Assets []struct {
					URL    string `plist:"url"`
					SHA256 string `plist:"sha256"`
				} `plist:"assets"`
				Metadata struct {
					Identifier string `plist:"bundle-identifier"`
					Version    string `plist:"bundle-version"`
				} `plist:"metadata"`
			} `plist:"items"`
		}
		body, err := f.manifest(t, signed)
		if err != nil || plist.Unmarshal(body, &manifest) != nil || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
			t.Fatal("could not fetch one package asset from the optional manifest")
		}
		entry := manifest.Items[0]
		asset := entry.Assets[0]
		if entry.Metadata.Identifier != toolItem.InstallerIdentifier || entry.Metadata.Version != f.first.InstallerVersion || asset.SHA256 != f.first.PackageSHA256 {
			t.Fatal("optional manifest did not identify the pinned installer revision")
		}
		_, manifestAccess := hostedParts(t, signed, "manifest.plist")
		_, packageAccess := hostedParts(t, asset.URL, "package.pkg")
		if packageAccess.Expires() != manifestAccess.Expires() {
			t.Fatal("optional package and manifest access must expire together")
		}
		pkg, err := f.fetch(t, asset.URL)
		if err != nil {
			t.Fatal("could not fetch the pinned optional package")
		}
		digest := sha256.Sum256(pkg)
		if hex.EncodeToString(digest[:]) != f.first.PackageSHA256 {
			t.Fatal("served bytes did not match the pinned catalogue digest")
		}
		return asset.URL, pkg
	}
	packageURL, original := fetched(manifestURL)
	reserved, _ := reservationReaders(t, f)
	if _, err := reserved.manifest(t, manifestURL); err != nil {
		t.Fatalf("unheld optional manifest: %v", err)
	}
	claim := seedReservedAlias(t, f, enrolment)
	reserved.refuses(t, "reserved optional title", manifestURL, packageURL)
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=clock_timestamp() WHERE id=$1`, claim)
	exec(`UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=clock_timestamp(),release_reason='enrolment-reset' WHERE id=$1`, claim)
	id, _ := hostedParts(t, packageURL, "package.pkg")
	_, manifestAccess := hostedParts(t, manifestURL, "manifest.plist")
	if pkg, err := f.service.OpenHostedPackage(f.ctx, id, manifestAccess); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		if pkg.Body != nil {
			_ = pkg.Body.Close()
		}
		t.Fatal("manifest authority opened package bytes")
	}
	signer, err := deliveryurl.NewSigner(hostedKey{}, limits.HostedURLLifetime)
	if err != nil {
		t.Fatal("could not prepare synthetic command signer")
	}
	commandAccess, err := signer.Sign(f.ctx, nil, deliveryurl.Binding{
		Resource: deliveryurl.ResourcePackageManifest, Delivery: id, Revision: uuid.MustParse(f.first.ID),
		Enrolment: enrolment, Generation: generation,
	}, time.Now())
	if err != nil {
		t.Fatal("could not sign synthetic command binding")
	}
	if _, err := f.service.HostedManifest(f.ctx, id, commandAccess); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatal("command access authorised an optional publication")
	}

	promoted := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, promoted)
	if _, got := fetched(manifestURL); !bytes.Equal(got, original) {
		t.Fatal("promotion changed the optional publication's package bytes")
	}
	var stored string
	if err := pool.QueryRow(f.ctx, `SELECT payload->>'ManifestURL' FROM mdm_declaration_revisions WHERE id=$1`, configurationRevision).Scan(&stored); err != nil || stored != reference {
		t.Fatal("optional declaration payload did not retain its inert URL")
	}
	clock.ahead = limits.HostedURLLifetime + time.Second
	f.refuses(t, "expired authority", manifestURL, packageURL)
	renewed, err := issue(enrolment, generation, publication)
	if err != nil || renewed == manifestURL {
		t.Fatal("could not renew the same optional publication after expiry")
	}
	renewedPackage, _ := fetched(renewed)
	f.refuses(t, "expired authority after renewal", manifestURL, packageURL)
	currentGeneration := uuid.New()
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, currentGeneration)
	f.refuses(t, "previous authentication generation", renewed, renewedPackage)

	fresh, err := issue(enrolment, currentGeneration, publication)
	if err != nil {
		t.Fatal("could not issue to the current instalment")
	}
	freshPackage, _ := fetched(fresh)
	replacement := uuid.New()
	exec(`INSERT INTO mdm_declaration_revisions(id, declaration_id, payload) VALUES ($1,$2,'{"StandardConfigurations":["example.catalogue.optional"],"Predicate":"TRUEPREDICATE"}')`, replacement, activationDeclaration)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, activationDeclaration, replacement)
	f.refuses(t, "superseded activation revision", fresh, freshPackage)
	if signed, err := issue(enrolment, currentGeneration, publication); signed != "" || !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatal("the issuer accepted a superseded activation revision")
	}
	publication.ActivationRevision = replacement
	fresh, err = issue(enrolment, currentGeneration, publication)
	if err != nil {
		t.Fatal("could not issue for the replacement publication")
	}
	freshPackage, _ = fetched(fresh)

	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, activation)
	f.refuses(t, "withdrawn activation", fresh, freshPackage)
	publication.ActivationAssignment = uuid.New()
	exec(`INSERT INTO mdm_declaration_assignments(id, declaration_id, enrolment_id) VALUES ($1,$2,$3)`, publication.ActivationAssignment, activationDeclaration, enrolment)
	f.refuses(t, "reassigned activation", fresh, freshPackage)
	fresh, err = issue(enrolment, currentGeneration, publication)
	if err != nil {
		t.Fatal("could not issue for the reassigned publication")
	}
	freshPackage, _ = fetched(fresh)
	standing := assign(t, f, "enrolment", enrolment, pkgcatalogue.PolicyFixed, f.first.ID)
	f.refuses(t, "standing assignment takes precedence", fresh, freshPackage)
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(standing.ID)); err != nil {
		t.Fatal("could not withdraw the synthetic standing assignment")
	}
	// Confirm both URLs work before and after the command owns the title.
	// Holding the same URLs and clock constant isolates command ownership.
	freshPackage, _ = fetched(fresh)
	competing := f.queueOptionalCompetitor(t, enrolment)
	f.refuses(t, "enterprise install owns the target bundle", fresh, freshPackage)
	if signed, err := issue(enrolment, currentGeneration, publication); signed != "" || !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatal("the issuer signed a URL beside a queued enterprise install")
	}
	f.finishOptionalCompetitor(t, enrolment, competing)
	freshPackage, _ = fetched(fresh)
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, publication.Offer); err != nil {
		t.Fatal("could not withdraw the synthetic offer")
	}
	f.refuses(t, "withdrawn offer", fresh, freshPackage)
	if signed, err := issue(enrolment, currentGeneration, publication); signed != "" || !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatal("the issuer accepted a withdrawn offer")
	}
	if f.deliveries(t, enrolment) != 1 {
		t.Fatal("optional fetch queued a command delivery in addition to the fixture's one-off delivery")
	}
}

func (f deliveryFixture) queueOptionalCompetitor(t *testing.T, enrolment uuid.UUID) string {
	t.Helper()
	service, err := appinstall.NewService(f.h.ApplicationPool(), packageOrigin)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("synthetic one-off package")
	delivery, err := service.Create(f.ctx, f.owner, appinstall.Input{EnrolmentID: enrolment.String(),
		Package:          appinstall.Package{URL: "https://packages.example.test/one-off.pkg", SHA256: sha256.Sum256(body), Size: int64(len(body))},
		BundleIdentifier: toolItem.TargetBundleIdentifier, ExpectedVersion: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	return delivery.CommandUUID
}

func (f deliveryFixture) finishOptionalCompetitor(t *testing.T, enrolment uuid.UUID, competing string) {
	t.Helper()
	if id, kind := f.next(t, enrolment); id != competing || kind != "InstallEnterpriseApplication" {
		t.Fatalf("next command is %s, want the competing enterprise install", kind)
	}
	f.answered(t, enrolment, competing, "Error")
}
