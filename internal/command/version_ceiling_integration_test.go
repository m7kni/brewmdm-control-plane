package command

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type ceilingFixture struct {
	harness             *testdb.Harness
	service             *Store
	ownerID, sessionID  string
	endpoint            operationEndpointFixture
	observation         uuid.UUID
	policyRevision, key int64
}

// newCeilingFixture enrols one endpoint with a current policy and inventory in
// which curl is outdated (8.0 installed, 8.5 available) and depends on openssl
// (3.1 installed, 3.2 available), wget is outdated too, and rtmpdump and the
// cask firefox are up to date.
func newCeilingFixture(ctx context.Context, t *testing.T) *ceilingFixture {
	t.Helper()
	harness := startOperationSchema(t)
	f := &ceilingFixture{harness: harness, service: NewStore(harness.ApplicationPool()), observation: uuid.New()}
	f.ownerID, f.sessionID = seedOperationOwner(ctx, t, harness)
	f.endpoint = seedOperationEndpoint(ctx, t, harness, f.ownerID)
	f.policy(ctx, t)
	device := f.endpoint.endpointID
	digest := digestBytes("inventory")
	f.exec(ctx, t, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,clock_timestamp())`, device, digest)
	f.exec(ctx, t, `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		VALUES($1,$2,now(),now(),now(),now(),'1','5','hash',$3,true,'baseline')`, device, f.observation, digest)
	f.exec(ctx, t, `INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES($1,$2,$2,now(),'hash','[]',now())`, device, f.observation)
	f.pkg(ctx, t, "formula", "homebrew/core", "curl", `{"installed":[{"version":"8.0","installedOnRequest":true}],"outdated":true,"currentVersion":"8.5"}`)
	f.pkg(ctx, t, "formula", "", "openssl@3", `{"installed":[{"version":"3.1","installedOnRequest":false}],"outdated":true,"currentVersion":"3.2"}`)
	f.pkg(ctx, t, "formula", "homebrew/core", "wget", `{"installed":[{"version":"1.0","installedOnRequest":true}],"outdated":true,"currentVersion":"1.1"}`)
	f.pkg(ctx, t, "formula", "homebrew/core", "rtmpdump", `{"installed":[{"version":"2.0","installedOnRequest":true}],"outdated":false,"currentVersion":null}`)
	f.pkg(ctx, t, "cask", "homebrew/cask", "firefox", `{"installedVersion":"120.0","outdated":false,"currentVersion":null}`)
	edges := uuid.New()
	f.exec(ctx, t, `INSERT INTO homebrew_dependency_edge_observations(device_id,observation_id,collected_at,accepted_at,content_digest,became_current) VALUES($1,$2,now(),now(),$3,true)`, device, edges, digest)
	f.exec(ctx, t, `INSERT INTO device_homebrew_dependency_edge_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, device, edges)
	// curl -> libssh -> openssl, so the ceilinged package is transitive. wget and
	// rtmpdump depend on openssl too.
	f.exec(ctx, t, `INSERT INTO device_homebrew_dependency_edge_current(device_id,observation_id,family,dependent_tap_key,dependent_token,dependency_tap_key,dependency_token)
		VALUES($1,$2,'declared','homebrew/core','curl','homebrew/core','libssh'),($1,$2,'declared','','libssh','','openssl@3'),
			($1,$2,'installed','homebrew/core','wget','homebrew/core','openssl@3'),($1,$2,'declared','homebrew/core','rtmpdump','','openssl@3')`, device, edges)
	return f
}

func (f *ceilingFixture) exec(ctx context.Context, t *testing.T, statement string, arguments ...any) {
	t.Helper()
	if _, err := f.harness.MigrationPool().Exec(ctx, statement, arguments...); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}

func (f *ceilingFixture) pkg(ctx context.Context, t *testing.T, kind, tap, token, facts string) {
	t.Helper()
	f.exec(ctx, t, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES($1,$2,$3,$4,$5,now(),$6)
		ON CONFLICT (device_id,kind,tap_key,token) DO UPDATE SET facts=EXCLUDED.facts`, f.endpoint.endpointID, kind, tap, token, f.observation, facts)
}

type ceilingRow struct{ kind, identity, maximum string }

func formulaCeiling(identity, maximum string) ceilingRow {
	return ceilingRow{"formula", identity, maximum}
}

func caskCeiling(identity, maximum string) ceilingRow {
	return ceilingRow{"cask", identity, maximum}
}

// policy publishes a new fleet baseline that carries exactly these ceilings.
func (f *ceilingFixture) policy(ctx context.Context, t *testing.T, ceilings ...ceilingRow) {
	t.Helper()
	f.policyRevision++
	seedOperationEffectivePolicy(ctx, t, f.harness, f.endpoint.endpointID, f.policyRevision)
	for _, row := range ceilings {
		f.exec(ctx, t, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES($1,$2,$3,$4)`, f.policyRevision, row.kind, row.identity, row.maximum)
	}
}

func (f *ceilingFixture) create(ctx context.Context, operation protocol.HomebrewPolicyOperationV1, kind, identity string) (CreateResult, error) {
	f.key++
	input := operationCreateInput(f.ownerID, f.sessionID, []string{f.endpoint.endpointID}, string(operation)+kind+identity+uuid.NewString())
	input.Operation, input.Target = operation, protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(kind), Identity: identity}
	return f.service.Create(ctx, input)
}

func (f *ceilingFixture) upgradeFirefox(ctx context.Context, policy protocol.HomebrewCaskUpgradePolicyV1) (CreateResult, error) {
	input := operationCreateInput(f.ownerID, f.sessionID, []string{f.endpoint.endpointID}, "firefox"+uuid.NewString())
	input.Operation, input.Target = ceilingUpgrade, protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Cask, Identity: ceilingFirefox}
	input.CaskUpgradePolicy = &policy
	return f.service.Create(ctx, input)
}

func (f *ceilingFixture) binding(ctx context.Context, t *testing.T) DeviceBinding {
	t.Helper()
	return DeviceBinding{EndpointID: f.endpoint.endpointID, KeyID: f.endpoint.keyID, SessionID: seedOperationDeviceSession(ctx, t, f.harness, f.endpoint)}
}

// target returns the state and the terminal disposition of an operation's one
// target.
func (f *ceilingFixture) target(ctx context.Context, t *testing.T, operation string) (string, string) {
	t.Helper()
	var value string
	var disposition *string
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT state,terminal_disposition FROM operation_targets WHERE operation_id=$1`, operation).Scan(&value, &disposition); err != nil {
		t.Fatal(err)
	}
	if disposition == nil {
		return value, ""
	}
	return value, *disposition
}

// acknowledged offers the endpoint its next operation and acknowledges it.
func (f *ceilingFixture) acknowledged(ctx context.Context, t *testing.T, device DeviceBinding) (protocol.OperationOfferV1, string) {
	t.Helper()
	offer, err := f.service.NextOffer(ctx, device)
	if err != nil {
		t.Fatal(err)
	}
	journal := encodedDigest("ceiling-journal")
	if _, err := f.service.Acknowledge(ctx, device, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, AcknowledgedAt: testUnixNow(),
	}); err != nil {
		t.Fatal(err)
	}
	return offer, journal
}

const (
	ceilingInstall   = protocol.HomebrewPolicyOperationV1Install
	ceilingUpgrade   = protocol.HomebrewPolicyOperationV1Upgrade
	ceilingUninstall = protocol.HomebrewPolicyOperationV1Uninstall
	ceilingCurl      = "homebrew/core/curl"
	ceilingOpenSSL   = "homebrew/core/openssl@3"
	ceilingFirefox   = "homebrew/cask/firefox"
	caskInclude      = protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
	caskSkip         = protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
)

func TestVersionCeilingAdmission(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	for _, test := range []struct {
		name      string
		ceilings  []ceilingRow
		operation protocol.HomebrewPolicyOperationV1
		kind      string
		identity  string
		held      bool
	}{
		{"no ceilings", nil, ceilingUpgrade, "formula", ceilingCurl, false},
		{"upgrade below", []ceilingRow{formulaCeiling(ceilingCurl, "9")}, ceilingUpgrade, "formula", ceilingCurl, false},
		{"upgrade equal", []ceilingRow{formulaCeiling(ceilingCurl, "8.5.0")}, ceilingUpgrade, "formula", ceilingCurl, false},
		{"upgrade above", []ceilingRow{formulaCeiling(ceilingCurl, "8.4.99")}, ceilingUpgrade, "formula", ceilingCurl, true},
		{"install above", []ceilingRow{formulaCeiling(ceilingCurl, "8.4")}, ceilingInstall, "formula", ceilingCurl, true},
		{"install of a package never observed", []ceilingRow{formulaCeiling("homebrew/core/jq", "99")}, ceilingInstall, "formula", "homebrew/core/jq", true},
		{"missing edge does not rule out a capped dependency", []ceilingRow{formulaCeiling("homebrew/core/jq", "1")}, ceilingUpgrade, "formula", ceilingCurl, true},
		{"missing edge does not rule out a capped outdated dependent", []ceilingRow{formulaCeiling("homebrew/core/wget", "1")}, ceilingUpgrade, "formula", "homebrew/core/rtmpdump", true},
		{"same name of the other kind unaffected", []ceilingRow{caskCeiling("homebrew/cask/curl", "1")}, ceilingUpgrade, "formula", ceilingCurl, false},
		{"uninstall is never held", []ceilingRow{formulaCeiling(ceilingCurl, "1")}, ceilingUninstall, "formula", ceilingCurl, false},
		{"dependency above", []ceilingRow{formulaCeiling(ceilingOpenSSL, "3.1")}, ceilingUpgrade, "formula", ceilingCurl, true},
		{"dependency within", []ceilingRow{formulaCeiling(ceilingOpenSSL, "3.2")}, ceilingUpgrade, "formula", ceilingCurl, false},
		// Homebrew upgrades the outdated dependents of what it moves.
		{"outdated dependent above", []ceilingRow{formulaCeiling(ceilingCurl, "8.4")}, ceilingUpgrade, "formula", ceilingOpenSSL, true},
		{"outdated dependent above, install", []ceilingRow{formulaCeiling(ceilingCurl, "8.4")}, ceilingInstall, "formula", "homebrew/core/libssh", true},
		{"outdated dependent within", []ceilingRow{formulaCeiling(ceilingCurl, "8.5")}, ceilingUpgrade, "formula", ceilingOpenSSL, false},
		{"outdated dependent of an outdated dependency", []ceilingRow{formulaCeiling("homebrew/core/wget", "1.0")}, ceilingUpgrade, "formula", ceilingCurl, true},
		{"up-to-date dependent above", []ceilingRow{formulaCeiling("homebrew/core/rtmpdump", "1")}, ceilingUpgrade, "formula", ceilingOpenSSL, false},
		{"removing a dependency holds nothing", []ceilingRow{formulaCeiling(ceilingCurl, "8.4")}, ceilingUninstall, "formula", ceilingOpenSSL, false},
		{"dependency never observed", []ceilingRow{formulaCeiling("homebrew/core/libssh", "99")}, ceilingUpgrade, "formula", ceilingCurl, true},
	} {
		f.policy(ctx, t, test.ceilings...)
		_, err := f.create(ctx, test.operation, test.kind, test.identity)
		if test.held && (!errors.Is(err, ErrVersionCeiling) || !errors.Is(err, ErrConflict)) {
			t.Errorf("%s: error = %v, want a version ceiling conflict", test.name, err)
		}
		if !test.held && err != nil {
			t.Errorf("%s: error = %v", test.name, err)
		}
	}

	// A version the order cannot compare proves nothing.
	f.pkg(ctx, t, "formula", "homebrew/core", "curl", `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.0-rc1"}`)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "99"))
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); !errors.Is(err, ErrVersionCeiling) {
		t.Errorf("incomparable available version = %v, want held", err)
	}
	// An installed dependency with no outdated evidence isn't proven up to date.
	f.pkg(ctx, t, "formula", "", "openssl@3", `{"installed":[{"version":"3.2"}]}`)
	f.policy(ctx, t, formulaCeiling(ceilingOpenSSL, "3.1"))
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); !errors.Is(err, ErrVersionCeiling) {
		t.Errorf("dependency with no outdated evidence = %v, want held", err)
	}
	// An up-to-date dependency is not mutated, so it holds nothing back.
	f.pkg(ctx, t, "formula", "", "openssl@3", `{"installed":[{"version":"3.2"}],"outdated":false,"currentVersion":null}`)
	f.policy(ctx, t, formulaCeiling(ceilingOpenSSL, "3.1"))
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); err != nil {
		t.Errorf("up-to-date dependency held its dependant: %v", err)
	}
	// Catalogue metadata leaves out the formula revision, so 1.7 may be 1.7_9.
	f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata='[{"kind":"formula","identity":"homebrew/core/jq","availableVersion":"1.7"}]'`)
	for _, test := range []struct {
		maximum string
		held    bool
	}{{"1.8", false}, {"1.7", true}, {"1.7_3", true}, {"1.6", true}, {"1.6_99", true}} {
		f.policy(ctx, t, formulaCeiling("homebrew/core/jq", test.maximum))
		_, err := f.create(ctx, ceilingInstall, "formula", "homebrew/core/jq")
		if errors.Is(err, ErrVersionCeiling) != test.held || (!test.held && err != nil) {
			t.Errorf("install with catalogue version 1.7 and ceiling %s = %v, want held %t", test.maximum, err, test.held)
		}
	}
	// Homebrew's own target is complete, so it decides beside the catalogue.
	f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata='[{"kind":"formula","identity":"homebrew/core/curl","availableVersion":"8.5"}]'`)
	f.pkg(ctx, t, "formula", "homebrew/core", "curl", `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}`)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.5"))
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); err != nil {
		t.Errorf("complete version equal to the ceiling: %v", err)
	}
}

func TestVersionCeilingConflictingInventoryIsUnproven(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "9"))
	session := auth.Session{ID: f.sessionID, UserID: f.ownerID, Scope: auth.GeneralSession}
	service := versionceiling.NewService(f.harness.ApplicationPool(), 10)
	f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata='[{"kind":"formula","identity":"homebrew/core/curl","availableVersion":"8.5"}]' WHERE device_id=$1`, f.endpoint.endpointID)

	for _, test := range []struct {
		name, aliasFacts string
		conflicting      bool
	}{
		{name: "one observation"},
		{name: "agreeing aliases", aliasFacts: `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.5"}`},
		{name: "different within-ceiling version", aliasFacts: `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.6"}`, conflicting: true},
		{name: "above ceiling", aliasFacts: `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"9.1"}`, conflicting: true},
		{name: "incomparable", aliasFacts: `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"HEAD"}`, conflicting: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.aliasFacts != "" {
				f.pkg(ctx, t, "formula", "", "curl", test.aliasFacts)
			}
			for _, target := range []string{ceilingCurl, ceilingOpenSSL} {
				_, err := f.create(ctx, ceilingUpgrade, "formula", target)
				if test.conflicting && !errors.Is(err, ErrVersionCeiling) || !test.conflicting && err != nil {
					t.Errorf("upgrade %s: err=%v, want held=%t", target, err, test.conflicting)
				}
			}
			page, err := service.List(ctx, session)
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("held-back page = %+v, %v", page, err)
			}
			item := page.Items[0]
			want := versionceiling.DeviceCounts{Covered: 1, Installed: 1}
			if test.conflicting {
				want.Unproven = 1
				if len(item.Installed) != 0 || item.NewestAvailable != (versionceiling.Newest{State: "unavailable"}) {
					t.Errorf("conflicting observations supplied a version: %+v", item)
				}
			} else if len(item.Installed) != 1 || item.Installed[0] != (versionceiling.InstalledVersion{Version: "8.0", Relation: "within", Devices: 1}) ||
				item.NewestAvailable.State != "observed" || item.NewestAvailable.Version == nil || *item.NewestAvailable.Version != "8.5" || item.NewestAvailable.RevisionOmitted {
				t.Errorf("agreeing observations did not supply one complete version: %+v", item)
			}
			if item.Devices != want {
				t.Errorf("counts = %+v, want %+v", item.Devices, want)
			}
		})
	}
}

// Without prospective dependency evidence, a formula may be pulled in whether
// it is installed and outdated or not installed at all.
func TestVersionCeilingWithNoReportedDependencies(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	f.exec(ctx, t, `DELETE FROM device_homebrew_dependency_edge_current`)
	f.exec(ctx, t, `DELETE FROM device_homebrew_dependency_edge_heads`)
	for _, test := range []struct {
		name    string
		ceiling ceilingRow
		held    bool
	}{
		{"installed and outdated above", formulaCeiling(ceilingCurl, "8.4"), true},
		{"installed and outdated within", formulaCeiling(ceilingCurl, "8.5"), false},
		{"installed and up to date above", formulaCeiling("homebrew/core/rtmpdump", "1"), false},
		{"not installed", formulaCeiling("homebrew/core/jq", "1"), true},
	} {
		f.policy(ctx, t, test.ceiling)
		_, err := f.create(ctx, ceilingUpgrade, "formula", ceilingOpenSSL)
		if errors.Is(err, ErrVersionCeiling) != test.held || (!test.held && err != nil) {
			t.Errorf("%s: error = %v, want held %t", test.name, err, test.held)
		}
	}
}

// Inventory's outdated read skips a self-updating cask, so "not outdated" is not
// a newest version for an upgrade that includes one.
func TestVersionCeilingOnACaskNeedsItsNewestVersion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	const (
		upToDate     = `{"installedVersion":"120.0","autoUpdates":null,"outdated":false,"currentVersion":null}`
		selfUpdating = `{"installedVersion":"120.0","autoUpdates":true,"outdated":false,"currentVersion":null}`
		outdated     = `{"installedVersion":"120.0","autoUpdates":true,"outdated":true,"currentVersion":"121.0"}`
	)
	for _, test := range []struct {
		name    string
		facts   string
		policy  protocol.HomebrewCaskUpgradePolicyV1
		ceiling ceilingRow
		held    bool
	}{
		{"up to date within, include", upToDate, caskInclude, caskCeiling(ceilingFirefox, "120"), true},
		{"up to date within, skip", upToDate, caskSkip, caskCeiling(ceilingFirefox, "120"), false},
		{"up to date above, skip", upToDate, caskSkip, caskCeiling(ceilingFirefox, "119"), true},
		{"self-updating within, include", selfUpdating, caskInclude, caskCeiling(ceilingFirefox, "120"), true},
		{"self-updating within, skip", selfUpdating, caskSkip, caskCeiling(ceilingFirefox, "120"), true},
		{"newest reported within, include", outdated, caskInclude, caskCeiling(ceilingFirefox, "121"), false},
		{"newest reported within, skip", outdated, caskSkip, caskCeiling(ceilingFirefox, "121"), false},
		{"newest reported above, include", outdated, caskInclude, caskCeiling(ceilingFirefox, "120"), true},
		{"no ceiling on this cask", selfUpdating, caskInclude, caskCeiling("homebrew/cask/other", "1"), false},
		{"formula ceiling, outdated formula above", selfUpdating, caskInclude, formulaCeiling(ceilingCurl, "1"), true},
		{"formula ceiling, missing formula unproven", selfUpdating, caskInclude, formulaCeiling("homebrew/core/jq", "1"), true},
		{"formula ceiling, outdated formula within", selfUpdating, caskInclude, formulaCeiling(ceilingCurl, "8.5"), false},
	} {
		f.pkg(ctx, t, "cask", "homebrew/cask", "firefox", test.facts)
		f.policy(ctx, t, test.ceiling)
		_, err := f.upgradeFirefox(ctx, test.policy)
		if errors.Is(err, ErrVersionCeiling) != test.held || (!test.held && err != nil) {
			t.Errorf("%s: error = %v, want held %t", test.name, err, test.held)
		}
	}

	// The offer and the start decide with the policy the operation was created
	// with.
	const moved = `{"installedVersion":"121.0","autoUpdates":null,"outdated":false,"currentVersion":null}`
	for _, test := range []struct {
		name   string
		policy protocol.HomebrewCaskUpgradePolicyV1
		after  string
		held   bool
	}{
		{"include, unchanged", caskInclude, outdated, false},
		{"include, newest version no longer reported", caskInclude, moved, true},
		{"skip, newest version no longer reported", caskSkip, moved, false},
	} {
		for _, at := range []string{"offer", "start"} {
			t.Run(test.name+" at "+at, func(t *testing.T) {
				ctx := t.Context()
				f := newCeilingFixture(ctx, t)
				f.pkg(ctx, t, "cask", "homebrew/cask", "firefox", outdated)
				f.policy(ctx, t, caskCeiling(ceilingFirefox, "121"))
				created, err := f.upgradeFirefox(ctx, test.policy)
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
				device := f.binding(ctx, t)
				if at == "offer" {
					f.pkg(ctx, t, "cask", "homebrew/cask", "firefox", test.after)
					_, err = f.service.NextOffer(ctx, device)
					if errors.Is(err, ErrNotFound) != test.held || (!test.held && err != nil) {
						t.Errorf("%s at offer: error = %v, want held %t", test.name, err, test.held)
					}
				} else {
					offer, journal := f.acknowledged(ctx, t, device)
					f.pkg(ctx, t, "cask", "homebrew/cask", "firefox", test.after)
					_, err = f.service.Start(ctx, device, operationStart(offer, journal, offer.PolicyIdentity, "cask-pre-state"))
					if errors.Is(err, ErrConflict) != test.held || (!test.held && err != nil) {
						t.Errorf("%s at start: error = %v, want held %t", test.name, err, test.held)
					}
				}
				if value, disposition := f.target(ctx, t, created.Request.OperationID); (value == "failed" && disposition == "policy-changed") != test.held {
					t.Errorf("%s at %s: target %s/%s, want held %t", test.name, at, value, disposition, test.held)
				}
			})
		}
	}
}

// The newest version can pass the ceiling after an operation was created, so
// the offer and the start each decide again.
func TestVersionCeilingIsDecidedAgainAtOfferAndStart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	newer := `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.6"}`
	f := newCeilingFixture(ctx, t)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.5"))
	created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
	if err != nil {
		t.Fatal(err)
	}
	f.pkg(ctx, t, "formula", "homebrew/core", "curl", newer)
	if offer, err := f.service.NextOffer(ctx, f.binding(ctx, t)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("held upgrade was offered: %+v, %v", offer, err)
	}
	if value, disposition := f.target(ctx, t, created.Request.OperationID); value != "failed" || disposition != "policy-changed" {
		t.Fatalf("held target = %s/%s", value, disposition)
	}

	for _, test := range []struct {
		name   string
		change func(*testing.T, *ceilingFixture)
		held   bool
	}{
		{"unchanged", func(*testing.T, *ceilingFixture) {}, false},
		{"newer version published", func(t *testing.T, f *ceilingFixture) {
			f.pkg(t.Context(), t, "formula", "homebrew/core", "curl", newer)
		}, true},
		// Authority changes refuse the old offer in either direction.
		{"ceiling lowered", func(t *testing.T, f *ceilingFixture) { f.policy(t.Context(), t, formulaCeiling(ceilingCurl, "8.4")) }, true},
		{"ceiling removed", func(t *testing.T, f *ceilingFixture) { f.policy(t.Context(), t) }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			f := newCeilingFixture(ctx, t)
			f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.5"))
			created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
			if err != nil {
				t.Fatal(err)
			}
			device := f.binding(ctx, t)
			offer, journal := f.acknowledged(ctx, t, device)
			test.change(t, f)
			_, err = f.service.Start(ctx, device, operationStart(offer, journal, offer.PolicyIdentity, "ceiling-pre-state"))
			value, disposition := f.target(ctx, t, created.Request.OperationID)
			if !test.held && (err != nil || value != "running") {
				t.Errorf("%s: start = %v, target %s", test.name, err, value)
			}
			if test.held && (!errors.Is(err, ErrConflict) || value != "failed" || disposition != "policy-changed") {
				t.Errorf("%s: start = %v, target %s/%s", test.name, err, value, disposition)
			}
		})
	}
}

func TestVersionCeilingOfferUsesCurrentPolicyAndEvidence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"queued under old fleet policy", "queued before device policy selected", "offered with newer inventory", "acknowledged with newer inventory", "unchanged acknowledged offer"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			f := newCeilingFixture(ctx, t)
			f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.5"))
			created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
			if err != nil {
				t.Fatal(err)
			}
			binding := f.binding(ctx, t)
			var previous protocol.OperationOfferV1
			switch scenario {
			case "queued under old fleet policy":
				f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.4"))
			case "queued before device policy selected":
				scopedRevision := f.policyRevision + 1
				seedOperationScopedEffectivePolicy(ctx, t, f.harness, f.endpoint.endpointID, scopedRevision)
				f.exec(ctx, t, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES($1,'formula',$2,'8.4')`, scopedRevision, ceilingCurl)
			case "offered with newer inventory":
				if _, err := f.service.NextOffer(ctx, binding); err != nil {
					t.Fatal(err)
				}
			case "acknowledged with newer inventory", "unchanged acknowledged offer":
				previous, _ = f.acknowledged(ctx, t, binding)
			}
			if scenario == "offered with newer inventory" || scenario == "acknowledged with newer inventory" {
				f.pkg(ctx, t, "formula", "homebrew/core", "curl", `{"installed":[{"version":"8.0"}],"outdated":true,"currentVersion":"8.6"}`)
			}
			offer, err := f.service.NextOffer(ctx, binding)
			if scenario == "unchanged acknowledged offer" {
				if err != nil || offer != previous {
					t.Fatalf("unchanged offer was not replayed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNotFound) || offer.OperationID != "" {
				t.Errorf("offer was not withheld: returned an operation = %t, error = %v", offer.OperationID != "", err)
			}
			if value, disposition := f.target(ctx, t, created.Request.OperationID); value != "failed" || disposition != "policy-changed" {
				t.Errorf("held target = %s/%s", value, disposition)
			}
		})
	}
}

// AC3: removing the ceiling resumes the ordinary upgrade end to end, and the
// other checks on that path still apply.
func TestRemovingAVersionCeilingResumesTheUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.4"))
	if _, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl); !errors.Is(err, ErrVersionCeiling) {
		t.Fatalf("upgrade under the ceiling = %v, want held", err)
	}
	f.policy(ctx, t)
	created, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
	if err != nil {
		t.Fatalf("upgrade after removal: %v", err)
	}
	device := f.binding(ctx, t)
	offer, err := f.service.NextOffer(ctx, device)
	if err != nil || offer.OperationID != created.Request.OperationID || offer.Operation != ceilingUpgrade {
		t.Fatalf("offer after removal = %+v, %v", offer, err)
	}
	// The signed-policy binding is untouched by the removal.
	f.policy(ctx, t)
	journal := encodedDigest("removed-journal")
	if _, err := f.service.Acknowledge(ctx, device, protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, AcknowledgedAt: testUnixNow(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Start(ctx, device, operationStart(offer, journal, offer.PolicyIdentity, "removed-pre-state")); !errors.Is(err, ErrConflict) {
		t.Fatalf("start under a superseded policy = %v, want conflict", err)
	}

	// Retry with a fresh operation under the current policy, not with the stale
	// offer. A new offer alone does not show that an upgrade can start.
	fresh, err := f.create(ctx, ceilingUpgrade, "formula", ceilingCurl)
	if err != nil {
		t.Fatalf("create fresh upgrade: %v", err)
	}
	offer, journal = f.acknowledged(ctx, t, device)
	if offer.OperationID != fresh.Request.OperationID || offer.Operation != ceilingUpgrade {
		t.Fatalf("fresh upgrade offer = %+v", offer)
	}
	if _, err := f.service.Start(ctx, device, operationStart(offer, journal, offer.PolicyIdentity, "fresh-pre-state")); err != nil {
		t.Fatalf("start fresh upgrade after removal: %v", err)
	}
	if state, disposition := f.target(ctx, t, fresh.Request.OperationID); state != "running" || disposition != "" {
		t.Fatalf("fresh target = %s/%s, want running", state, disposition)
	}
}

// AC2: the held-back list comes from real inventory rows and names the policy
// that carries each ceiling.
func TestHeldBackListReadsInventoryAndScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	harness := f.harness
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.4"), formulaCeiling("homebrew/core/jq", "1.6"), caskCeiling("homebrew/cask/firefox", "119"))
	fleetRevision := f.policyRevision
	// A second endpoint is governed by its own policy, with another ceiling.
	scoped := seedOperationEndpoint(ctx, t, harness, f.ownerID)
	scopedRevision := fleetRevision + 1
	f.exec(ctx, t, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,$2,$3,now(),1,'p',$4)`, uuid.New(), scopedRevision, f.ownerID, digestBytes("scoped"))
	f.exec(ctx, t, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES($1,'device',$2,now())`, scopedRevision, scoped.endpointID)
	f.exec(ctx, t, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES($1,'formula',$2,'7')`, scopedRevision, ceilingCurl)
	f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata='[{"kind":"formula","identity":"homebrew/core/jq","availableVersion":"1.7.1"},{"kind":"formula","identity":"homebrew/core/other","availableVersion":"9"}]'`)

	session := auth.Session{ID: f.sessionID, UserID: f.ownerID, Scope: auth.GeneralSession}
	page, err := versionceiling.NewService(harness.ApplicationPool(), 10).List(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if strconv.FormatUint(page.Revision, 10) != strconv.FormatInt(fleetRevision, 10) || len(page.Ceilings) != 3 || len(page.Items) != 4 || page.Truncated {
		t.Fatalf("page = %+v", page)
	}
	item := func(scope, identity string) versionceiling.HeldItem {
		t.Helper()
		for _, value := range page.Items {
			if value.Scope.Kind == scope && value.Package.Identity == identity {
				return value
			}
		}
		t.Fatalf("no %s item for %s: %+v", scope, identity, page.Items)
		return versionceiling.HeldItem{}
	}
	curl := item("fleet", ceilingCurl)
	if curl.MaximumVersion != "8.4" || curl.Devices != (versionceiling.DeviceCounts{Covered: 1, Installed: 1, HeldBack: 1}) ||
		len(curl.Installed) != 1 || curl.Installed[0] != (versionceiling.InstalledVersion{Version: "8.0", Relation: "within", Devices: 1}) ||
		curl.NewestAvailable.State != "observed" || *curl.NewestAvailable.Version != "8.5" || curl.NewestAvailable.RevisionOmitted {
		t.Errorf("curl = %+v", curl)
	}
	jq := item("fleet", "homebrew/core/jq")
	if jq.Devices != (versionceiling.DeviceCounts{Covered: 1, InstallAboveCeiling: 1}) || len(jq.Installed) != 0 || jq.NewestAvailable.State != "observed" || *jq.NewestAvailable.Version != "1.7.1" || !jq.NewestAvailable.RevisionOmitted {
		t.Errorf("jq = %+v", jq)
	}
	firefox := item("fleet", "homebrew/cask/firefox")
	if firefox.Devices != (versionceiling.DeviceCounts{Covered: 1, Installed: 1, AboveCeiling: 1}) || firefox.NewestAvailable.State != "unavailable" {
		t.Errorf("firefox = %+v", firefox)
	}
	own := item("device", ceilingCurl)
	if own.MaximumVersion != "7" || own.Scope.ID == nil || *own.Scope.ID != scoped.endpointID || strconv.FormatUint(own.Scope.PolicyRevision, 10) != strconv.FormatInt(scopedRevision, 10) || own.Devices != (versionceiling.DeviceCounts{Covered: 1}) {
		t.Errorf("scoped curl = %+v", own)
	}
	if short, err := versionceiling.NewService(harness.ApplicationPool(), 2).List(ctx, session); err != nil || len(short.Items) != 2 || !short.Truncated {
		t.Errorf("bounded page = %+v, %v", short, err)
	}
	stranger := session
	stranger.ID = uuid.NewString()
	if _, err := versionceiling.NewService(harness.ApplicationPool(), 10).List(ctx, stranger); !errors.Is(err, versionceiling.ErrForbidden) {
		t.Errorf("unknown session = %v, want forbidden", err)
	}
}

func TestVersionCeilingReportsCatalogueInstallHolds(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	const identity = "homebrew/core/example"
	session := auth.Session{ID: f.sessionID, UserID: f.ownerID, Scope: auth.GeneralSession}
	reader := versionceiling.NewService(f.harness.ApplicationPool(), 10)

	for _, scenario := range []struct {
		name, maximum   string
		candidate       *string
		catalogued      bool
		above, unproven uint64
		denied          bool
	}{
		{name: "newer than fixed ceiling", maximum: "1.6", candidate: new("1.7"), catalogued: true, above: 1, denied: true},
		{name: "same upstream version without revision", maximum: "1.7", candidate: new("1.7"), catalogued: true, unproven: 1, denied: true},
		{name: "catalogue has no version", maximum: "1.7", catalogued: true, unproven: 1, denied: true},
		{name: "not in inventory or catalogue", maximum: "1.7", denied: true},
		{name: "promoted ceiling admits candidate", maximum: "1.8", candidate: new("1.7"), catalogued: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f.policy(ctx, t, formulaCeiling(identity, scenario.maximum))
			f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata=
				CASE WHEN $2::boolean THEN jsonb_build_array(jsonb_build_object('kind','formula','identity',$3::text,'availableVersion',$4::text)) ELSE '[]'::jsonb END
				WHERE device_id=$1`, f.endpoint.endpointID, scenario.catalogued, identity, scenario.candidate)
			_, err := f.create(ctx, ceilingInstall, "formula", identity)
			if scenario.denied && !errors.Is(err, ErrVersionCeiling) || !scenario.denied && err != nil {
				t.Fatalf("install under ceiling %s = %v, want denied=%t", scenario.maximum, err, scenario.denied)
			}
			page, err := reader.List(ctx, session)
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("ceiling page = %+v, %v", page, err)
			}
			row := page.Items[0]
			if row.MaximumVersion != scenario.maximum || row.Devices.HeldBack != 0 || row.Devices.Installed != 0 || len(row.Installed) != 0 {
				t.Fatalf("uninstalled candidate was presented as an update or installed version: %+v", row)
			}
			if scenario.candidate == nil {
				if row.NewestAvailable.State != "unavailable" {
					t.Errorf("invented version evidence: %+v", row.NewestAvailable)
				}
			} else if newest := row.NewestAvailable; newest.State != "observed" || newest.Version == nil || *newest.Version != *scenario.candidate || !newest.RevisionOmitted {
				t.Errorf("lost the reported upstream version: %+v", newest)
			}
			encoded, err := json.Marshal(row.Devices)
			if err != nil {
				t.Fatal(err)
			}
			var evidence struct {
				InstallAboveCeiling *uint64 `json:"installAboveCeiling"`
				InstallUnproven     *uint64 `json:"installUnproven"`
			}
			if err := json.Unmarshal(encoded, &evidence); err != nil {
				t.Fatal(err)
			}
			if evidence.InstallAboveCeiling == nil || evidence.InstallUnproven == nil ||
				*evidence.InstallAboveCeiling != scenario.above || *evidence.InstallUnproven != scenario.unproven {
				t.Errorf("catalogue install evidence = %s; want above=%d and unproven=%d", encoded, scenario.above, scenario.unproven)
			}
		})
	}
}

func TestVersionCeilingDoesNotReadACatalogueSuffixAsAFormulaRevision(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	session := auth.Session{ID: f.sessionID, UserID: f.ownerID, Scope: auth.GeneralSession}
	reader := versionceiling.NewService(f.harness.ApplicationPool(), 10)

	for _, test := range []struct {
		name, upstream, maximum string
		current                 *string
		held                    bool
	}{
		{name: "ambiguous upstream below maximum", upstream: "2.0_1", maximum: "3", held: true},
		{name: "ambiguous upstream above maximum", upstream: "4.0_1", maximum: "3", held: true},
		{name: "same text from both sources", upstream: "2.2_1", maximum: "3", current: new("2.2_1"), held: true},
		{name: "complete version at maximum", upstream: "2.2", maximum: "2.2_1", current: new("2.2_1")},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.policy(ctx, t, formulaCeiling(ceilingCurl, test.maximum))
			f.exec(ctx, t, `UPDATE device_homebrew_inventory_heads SET catalogue_metadata=
				jsonb_build_array(jsonb_build_object('kind','formula','identity',$2::text,'availableVersion',$3::text))
				WHERE device_id=$1`, f.endpoint.endpointID, ceilingCurl, test.upstream)
			f.exec(ctx, t, `UPDATE device_homebrew_inventory_current_packages SET facts=
				jsonb_build_object('installed', jsonb_build_array(jsonb_build_object('version','2.1')),
				'outdated',$2::text IS NOT NULL,'currentVersion',$2::text)
				WHERE device_id=$1 AND kind='formula' AND tap_key='homebrew/core' AND token='curl'`, f.endpoint.endpointID, test.current)

			// A cap also applies when the formula might move as a side effect.
			for _, operation := range []struct {
				verb     protocol.HomebrewPolicyOperationV1
				identity string
			}{{ceilingInstall, ceilingCurl}, {ceilingUpgrade, ceilingCurl}, {ceilingUpgrade, "homebrew/core/wget"}} {
				_, err := f.create(ctx, operation.verb, "formula", operation.identity)
				if test.held && !errors.Is(err, ErrVersionCeiling) || !test.held && err != nil {
					t.Errorf("%s %s: error = %v, want held=%t", operation.verb, operation.identity, err, test.held)
				}
			}

			page, err := reader.List(ctx, session)
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("ceiling page = %+v, %v", page, err)
			}
			row := page.Items[0]
			wantCounts := versionceiling.DeviceCounts{Covered: 1, Installed: 1}
			if test.held {
				wantCounts.Unproven = 1
			}
			if row.MaximumVersion != test.maximum || row.Devices != wantCounts ||
				len(row.Installed) != 1 || row.Installed[0] != (versionceiling.InstalledVersion{Version: "2.1", Relation: "within", Devices: 1}) {
				t.Errorf("ceiling evidence = %+v, want %+v and installed version 2.1", row, wantCounts)
			}
			newest := row.NewestAvailable
			if test.current == nil {
				if newest != (versionceiling.Newest{State: "incomparable", HasIncomparableReports: true}) {
					t.Errorf("ambiguous catalogue version was ranked: %+v", newest)
				}
			} else if newest.State != "observed" || newest.Version == nil || *newest.Version != *test.current ||
				newest.RevisionOmitted || newest.HasIncomparableReports != test.held {
				t.Errorf("complete and ambiguous reports were not kept apart: %+v", newest)
			}
		})
	}
}

func TestHeldBackListCountsOnlyLiveAdvertisedSupport(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	harness := f.harness
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "9"))
	other := seedOperationEndpoint(ctx, t, harness, f.ownerID)
	live := seedOperationDeviceSession(ctx, t, harness, f.endpoint)
	duplicate := seedOperationDeviceSession(ctx, t, harness, f.endpoint)
	stale := seedOperationDeviceSession(ctx, t, harness, other)
	session := auth.Session{ID: f.sessionID, UserID: f.ownerID, Scope: auth.GeneralSession}
	service := versionceiling.NewService(harness.ApplicationPool(), 10)
	counts := func() versionceiling.DeviceCounts {
		t.Helper()
		page, err := service.List(ctx, session)
		if err != nil || len(page.Items) != 1 || page.Items[0].Devices.Covered != 2 {
			t.Fatalf("held-back page = %+v, %v", page, err)
		}
		return page.Items[0].Devices
	}
	advertise := func(id string) {
		t.Helper()
		f.exec(ctx, t, `UPDATE device_sessions SET reader_capabilities=ARRAY[$2::text] WHERE id=$1`, id, deviceauthv2.VersionCeilingsEnforcementCapabilityV1)
	}
	none := counts()
	advertise(live)
	one := counts()
	if one == none {
		t.Error("a live session did not contribute advertised support")
	}
	advertise(duplicate)
	if got := counts(); got != one {
		t.Errorf("two sessions for one device overcounted: %+v, want %+v", got, one)
	}
	advertise(stale)
	if got := counts(); got == one {
		t.Error("a second live device did not contribute advertised support")
	}
	f.exec(ctx, t, `UPDATE device_sessions SET idle_expires_at=created_at WHERE id=$1`, stale)
	if got := counts(); got != one {
		t.Errorf("idle-expired active session counted: %+v, want %+v", got, one)
	}
	f.exec(ctx, t, `UPDATE device_sessions SET absolute_expires_at=created_at WHERE id=$1`, stale)
	if got := counts(); got != one {
		t.Errorf("absolute-expired active session counted: %+v, want %+v", got, one)
	}
}

func TestHeldBackListRequiresGroupReadForGroupScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newCeilingFixture(ctx, t)
	harness := f.harness
	f.policy(ctx, t, formulaCeiling(ceilingCurl, "8.4"))
	groupEndpoint := seedOperationEndpoint(ctx, t, harness, f.ownerID)
	groupID := uuid.NewString()
	const groupName = "Test policy group"
	// The current revision FK is deferred until commit, so create the group and its revision together.
	if err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now())`, groupID, groupName, f.ownerID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,now())`, groupID, groupName, digestBytes("group-membership"), f.ownerID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, groupEndpoint.endpointID)
		return err
	}); err != nil {
		t.Fatalf("create group fixture: %v", err)
	}
	groupRevision := f.policyRevision + 1
	f.exec(ctx, t, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,$2,$3,now(),1,'p',$4)`, uuid.New(), groupRevision, f.ownerID, digestBytes("group-policy"))
	f.exec(ctx, t, `INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,group_id,group_revision,group_priority,activated_at) VALUES($1,'group',$2,1,1,now())`, groupRevision, groupID)
	f.exec(ctx, t, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES($1,'formula',$2,'7')`, groupRevision, ceilingCurl)

	user, sessionID := seedOperationUser(ctx, t, harness, "operator")
	role := uuid.New()
	f.exec(ctx, t, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Test conformance role',1,$2,now(),$2,now())`, role, f.ownerID)
	f.exec(ctx, t, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, authz.ConformanceRead)
	f.exec(ctx, t, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, user, role)
	session := auth.Session{ID: sessionID, UserID: user, Scope: auth.GeneralSession}
	service := versionceiling.NewService(harness.ApplicationPool(), 10)
	page, err := service.List(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Scope.Kind != "fleet" || page.Items[0].Devices.Covered != 1 || len(page.Ceilings) != 1 || page.Truncated {
		t.Errorf("conformance-only page did not contain just the fleet row: %+v", page)
	}
	f.exec(ctx, t, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, authz.DeviceGroupsRead)
	page, err = service.List(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("authorised page missing scoped item: %+v", page)
	}
	group := page.Items[1]
	if group.Scope.Kind != "group" || group.Scope.ID == nil || *group.Scope.ID != groupID || group.Scope.Name == nil || *group.Scope.Name != groupName || group.Devices.Covered != 1 {
		t.Errorf("authorised group item = %+v", group)
	}
}

// Self-service creates its operation on its own path and is held the same way.
func TestVersionCeilingHoldsSelfServiceInstalls(t *testing.T) {
	t.Parallel()
	harness := startOperationSchema(t)
	ctx := t.Context()
	_, _, _, _, _, token := seedLivePolicyEndpoint(ctx, t, harness)
	service := NewStore(harness.ApplicationPool())
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES(1,'formula','homebrew/core/sl','5')`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "held")); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("held self-service install = %v, want policy denied", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM policy_version_ceilings`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateDeviceSelfService(ctx, deviceSelfServiceCreateInput(token, "held")); err != nil {
		t.Fatalf("self-service install after removal: %v", err)
	}
}
