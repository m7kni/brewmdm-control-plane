package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Constructed from apple/device-management revision
// 9e7fdbe23990b2551c4b29b39bc8b0de956805eb, declarative/declarations/management/
// and declarative/status/management.client-capabilities.yaml (and its
// example1.json); not device-recorded evidence.
func clientCapabilities(versions, features string) string {
	return `{"supported-versions":` + versions + `,"supported-features":` + features + `,"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"management":["com.apple.management.organization-info","com.apple.management.properties","com.apple.management.server-capabilities"]},"status-items":["device.model.family"]}}`
}

func capabilitiesReport(capabilities string) string {
	return `{"StatusItems":{"management":{"client-capabilities":` + capabilities + `}},"Errors":[]}`
}

// setServerFeatures replaces the server's feature set for one test.
func setServerFeatures(t *testing.T, features map[string]serverFeature) {
	t.Helper()
	previous := serverFeatures
	serverFeatures = features
	t.Cleanup(func() { serverFeatures = previous })
}

type capabilityChannel struct {
	harness *testdb.Harness
	engine  *PostgresEngine
	id      uuid.UUID
}

func newCapabilityChannel(ctx context.Context, t *testing.T) capabilityChannel {
	t.Helper()
	harness := startDeclarativeEngineHarness(t)
	return capabilityChannel{harness: harness, id: seedDeclarativeEngineEnrolment(ctx, t, harness), engine: NewPostgresEngine(harness.ApplicationPool(), true).WithStatusSubscriptionsEnabled(true)}
}

func (c capabilityChannel) manifest(ctx context.Context, t *testing.T) Manifest {
	t.Helper()
	response, err := c.engine.Serve(ctx, declarativeRequest(c.id, endpointDeclarationItems, nil))
	var manifest Manifest
	if err != nil || json.Unmarshal(response.Body, &manifest) != nil {
		t.Fatalf("declaration-items = %s, %v", response.Body, err)
	}
	return manifest
}

// listed is the server token the stored manifest carries, "" when it lists no
// server-capabilities declaration. It reads the stored row, not a device read.
func (c capabilityChannel) listed(ctx context.Context, t *testing.T) string {
	t.Helper()
	var raw []byte
	if err := c.harness.ApplicationPool().QueryRow(ctx, `SELECT manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, c.id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	return managementToken(t, manifest)
}

func managementToken(t *testing.T, manifest Manifest) string {
	t.Helper()
	token := ""
	for _, item := range manifest.Declarations.Management {
		if item.Identifier != serverCapabilitiesIdentifier {
			continue
		}
		if token != "" || item.ServerToken == "" {
			t.Fatalf("management items = %+v", manifest.Declarations.Management)
		}
		token = item.ServerToken
	}
	return token
}

type servedDeclaration struct {
	Type, Identifier, ServerToken string
	Payload                       json.RawMessage
}

func (c capabilityChannel) fetch(ctx context.Context, t *testing.T, identifier string) servedDeclaration {
	t.Helper()
	response, err := c.engine.Serve(ctx, declarativeRequest(c.id, "declaration/management/"+identifier, nil))
	var served servedDeclaration
	if err != nil || json.Unmarshal(response.Body, &served) != nil {
		t.Fatalf("fetch %s = %s, %v", identifier, response.Body, err)
	}
	return served
}

func (c capabilityChannel) requireServed(ctx context.Context, t *testing.T, payload string) string {
	t.Helper()
	token := managementToken(t, c.manifest(ctx, t))
	served := c.fetch(ctx, t, serverCapabilitiesIdentifier)
	if token == "" || served.ServerToken != token || served.Type != serverCapabilitiesType || served.Identifier != serverCapabilitiesIdentifier || string(served.Payload) != payload {
		t.Fatalf("manifest token %q, served %+v payload %s, want %s", token, served, served.Payload, payload)
	}
	return token
}

func (c capabilityChannel) requireWithheld(ctx context.Context, t *testing.T, label string) {
	t.Helper()
	if token := managementToken(t, c.manifest(ctx, t)); token != "" {
		t.Fatalf("%s: server capabilities were listed", label)
	}
	if _, err := c.engine.Serve(ctx, declarativeRequest(c.id, "declaration/management/"+serverCapabilitiesIdentifier, nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("%s: fetch error = %v, want ErrDeclarationNotFound", label, err)
	}
}

func TestServerCapabilitiesAreAdvertisedOnEnabledCompatibleChannels(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := newCapabilityChannel(ctx, t)
	// A channel whose client already reported compatible capabilities, not enabled.
	if _, err := c.harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, clientCapabilities(`["1.0.0"]`, `{}`), c.id); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, c.harness, c.id)
	if _, err := c.engine.Save(ctx, SaveRequest{DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: "com.example.organisation", Payload: []byte(`{"Name":"Example"}`), EnrolmentIDs: []uuid.UUID{c.id}}); err != nil {
		t.Fatal(err)
	}
	if token := c.listed(ctx, t); token != "" {
		t.Fatal("a channel that is not enabled was given server capabilities")
	}
	if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
		t.Fatal(err)
	}
	if c.listed(ctx, t) == "" {
		t.Fatal("enablement did not advertise server capabilities")
	}
	// Apple publishes no optional protocol feature, so the accurate set is empty.
	const exact = `{"Version":"1.0.0","SupportedFeatures":{}}`
	token := c.requireServed(ctx, t, exact)
	if again := c.requireServed(ctx, t, exact); again != token {
		t.Fatal("an unchanged feature set changed the server token")
	}
	var stored int
	if err := c.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declarations WHERE declaration_type=$1`, serverCapabilitiesType).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("derived declaration stored %d rows, %v", stored, err)
	}
	// A report after enablement is how a fresh channel first learns its client.
	for label, capabilities := range map[string]string{
		"another protocol version": clientCapabilities(`["2.0.0"]`, `{}`),
		"no protocol version":      clientCapabilities(`[]`, `{}`),
		"malformed version list":   clientCapabilities(`"1.0.0"`, `{}`),
		"type not advertised":      `{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"management":["com.apple.management.organization-info"]}}}`,
	} {
		if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(capabilities)); err != nil {
			t.Fatal(err)
		}
		c.requireWithheld(ctx, t, label)
		if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0","2.0.0"]`, `{}`))); err != nil {
			t.Fatal(err)
		}
		if c.requireServed(ctx, t, exact) != token {
			t.Fatalf("%s: the same payload produced another token", label)
		}
	}
}

// A device that cannot be judged now keeps the revision its manifest lists.
func TestServerCapabilitiesStandWhileTheChannelCannotBeJudged(t *testing.T) {
	ctx := context.Background()
	c := newCapabilityChannel(ctx, t)
	if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
		t.Fatal(err)
	}
	c.requireWithheld(ctx, t, "before the first report")
	if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`))); err != nil {
		t.Fatal(err)
	}
	const exact = `{"Version":"1.0.0","SupportedFeatures":{}}`
	token := c.requireServed(ctx, t, exact)
	if _, err := c.harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`); err != nil {
		t.Fatal(err)
	}
	if c.requireServed(ctx, t, exact) != token {
		t.Fatal("a re-enrolment withdrew or revised the served revision before its first report")
	}
	setServerFeatures(t, map[string]serverFeature{"com.example.feature": {}})
	if _, err := c.engine.Serve(ctx, declarativeRequest(c.id, "declaration/management/"+serverCapabilitiesIdentifier, nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted revision fetch error = %v, want ErrDeclarationNotFound", err)
	}
}

func TestServerCapabilitiesAreRevisedWithTheServerFeatureSet(t *testing.T) {
	ctx := context.Background()
	c := newCapabilityChannel(ctx, t)
	if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{"com.example.negotiated":{}}`))); err != nil {
		t.Fatal(err)
	}
	empty := c.requireServed(ctx, t, `{"Version":"1.0.0","SupportedFeatures":{}}`)
	before := c.manifest(ctx, t).DeclarationsToken

	// The maintenance sweep of a build that supports more revises the stored
	// manifest without a declaration write or a device request.
	setServerFeatures(t, map[string]serverFeature{
		"com.example.plain":      {parameters: map[string]any{"parameter1": 1}},
		"com.example.negotiated": {negotiated: true},
		"com.example.unmatched":  {negotiated: true},
	})
	if err := c.engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	revised := c.listed(ctx, t)
	if revised == "" || revised == empty {
		t.Fatalf("sweep left the stored token at %q", revised)
	}
	// A negotiated feature is advertised only to a client that lists it.
	const exact = `{"Version":"1.0.0","SupportedFeatures":{"com.example.negotiated":{},"com.example.plain":{"parameter1":1}}}`
	if c.requireServed(ctx, t, exact) != revised {
		t.Fatal("the device read and the sweep disagree")
	}
	response, err := c.engine.Serve(ctx, declarativeRequest(c.id, endpointTokens, nil))
	var tokens struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err != nil || json.Unmarshal(response.Body, &tokens) != nil || tokens.SyncTokens.DeclarationsToken == before || tokens.SyncTokens.DeclarationsToken != c.manifest(ctx, t).DeclarationsToken {
		t.Fatalf("synchronisation tokens = %s, %v", response.Body, err)
	}
	if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`))); err != nil {
		t.Fatal(err)
	}
	if c.requireServed(ctx, t, `{"Version":"1.0.0","SupportedFeatures":{"com.example.plain":{"parameter1":1}}}`) == revised {
		t.Fatal("losing a negotiated feature did not revise the declaration")
	}

	// A device read alone revises it too, when the sweep has not run yet.
	setServerFeatures(t, map[string]serverFeature{})
	if c.requireServed(ctx, t, `{"Version":"1.0.0","SupportedFeatures":{}}`) != empty {
		t.Fatal("the same payload produced another token")
	}
}

func TestServerCapabilitiesRevisionWakesOnlyACompatibleChannel(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, versions string
		compatible     bool
	}{
		{"compatible", `["1.0.0"]`, true},
		{"unrelated protocol version", `["2.0.0"]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCapabilityChannel(ctx, t)
			if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(tc.versions, `{}`))); err != nil {
				t.Fatal(err)
			}
			queue := movedTarget{harness: c.harness, engine: c.engine, id: c.id}
			queue.requireSyncs(ctx, t, 0)
			before := queue.read(ctx, t).declarationsToken

			// A new server build adds a feature. The device has not polled since.
			setServerFeatures(t, map[string]serverFeature{"com.example.feature": {}})
			for range 2 {
				if err := c.engine.ReconcileStatusSubscriptions(ctx); err != nil {
					t.Fatal(err)
				}
				if tc.compatible {
					queue.requireSyncs(ctx, t, 1)
				} else {
					queue.requireSyncs(ctx, t, 0)
				}
			}
			if tc.compatible {
				c.requireServed(ctx, t, `{"Version":"1.0.0","SupportedFeatures":{"com.example.feature":{}}}`)
				if after := queue.read(ctx, t).declarationsToken; after == before {
					t.Fatal("the compatible channel kept the old manifest token")
				}
			} else {
				c.requireWithheld(ctx, t, tc.name)
				if after := queue.read(ctx, t).declarationsToken; after != before {
					t.Fatal("the unrelated channel's manifest token changed")
				}
			}
		})
	}
}

func TestServerCapabilitiesDeclarationIsReservedToTheServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newOperatorFixture(t, true)
	s := newOperatorFixtureService(f)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	before := operatorEffects(t, f)
	for name, request := range map[string]OperatorSaveRequest{
		"type":       {DeclarationClass: "management", DeclarationType: serverCapabilitiesType, Identifier: "com.example.capabilities", Payload: []byte(`{"Version":"1.0.0","SupportedFeatures":{}}`)},
		"identifier": {DeclarationClass: "management", DeclarationType: "com.apple.management.properties", Identifier: serverCapabilitiesIdentifier, Payload: []byte(`{}`)},
	} {
		request.EnrolmentIDs = []string{f.enrolmentA.String()}
		if _, err := s.Save(ctx, f.session, request, "reserved-save-"+name); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%s: operator save error = %v", name, err)
		}
	}
	requireOperatorEffectsUnchanged(t, f, before)

	// A row saved before the type was reserved is never served beside the
	// server's own, cannot be assigned again and can still be unassigned.
	stored := insertUnvalidatedDeclaration(ctx, t, f.harness, "management", serverCapabilitiesType, "com.example.older", []byte(`{"Version":"9.9.9","SupportedFeatures":{}}`))
	if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), stored, f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Assign(ctx, f.session, stored.String(), f.enrolmentB.String(), "reserved-assign-key"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("assign error = %v", err)
	}
	if err := engine.Enable(ctx, f.enrolmentA, "reserved-test"); err != nil {
		t.Fatal(err)
	}
	serve := func(endpoint string, data []byte) (Response, error) {
		request := declarativeRequest(f.enrolmentA, endpoint, data)
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = "operator-device-a", "operator-device-a"
		return engine.Serve(ctx, request)
	}
	if _, err := serve(endpointStatus, []byte(capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`)))); err != nil {
		t.Fatal(err)
	}
	response, err := serve(endpointDeclarationItems, nil)
	var manifest Manifest
	if err != nil || json.Unmarshal(response.Body, &manifest) != nil || len(manifest.Declarations.Management) != 1 || managementToken(t, manifest) == "" {
		t.Fatalf("declaration-items = %s, %v", response.Body, err)
	}
	if _, err := serve("declaration/management/com.example.older", nil); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("older row fetch error = %v, want ErrDeclarationNotFound", err)
	}
	if _, err := s.Unassign(ctx, f.session, stored.String(), f.enrolmentA.String(), "reserved-unassign-key"); err != nil {
		t.Fatalf("unassign: %v", err)
	}
}

func TestBuildServerCapabilitiesPayloadFollowsAppleTargetSupport(t *testing.T) {
	capabilities := ParseClientCapabilities([]byte(clientCapabilities(`["1.0.0"]`, `{}`)))
	for _, test := range []struct {
		name   string
		target schema.Target
		want   bool
	}{
		{"macOS device channel", schema.Target{OS: "macOS", OSVersion: "13.0", Channel: "device", Enrollment: "supervised", Scope: "system"}, true},
		{"macOS user channel", schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "user", Enrollment: "user", Scope: "user"}, true},
		{"iOS", schema.Target{OS: "iOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}, true},
		{"macOS before its floor", schema.Target{OS: "macOS", OSVersion: "12.6", Channel: "device", Enrollment: "supervised", Scope: "system"}, false},
		{"unknown version", schema.Target{OS: "macOS", Channel: "device", Enrollment: "supervised", Scope: "system"}, false},
	} {
		payload, err := BuildServerCapabilitiesPayload(capabilities, test.target)
		if err != nil || (payload != nil) != test.want {
			t.Errorf("%s: payload %s, %v", test.name, payload, err)
		}
	}
	if payload, err := BuildServerCapabilitiesPayload(ClientCapabilities{}, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}); err != nil || payload != nil {
		t.Errorf("unreported client: payload %s, %v", payload, err)
	}
}

// requireListed is the stored manifest and both served reads agreeing on token.
func (c capabilityChannel) requireListed(ctx context.Context, t *testing.T, label, token, payload string) {
	t.Helper()
	if c.listed(ctx, t) != token {
		t.Fatalf("%s: the stored manifest lists %q, want %q", label, c.listed(ctx, t), token)
	}
	if c.requireServed(ctx, t, payload) != token {
		t.Fatalf("%s: the served revision changed", label)
	}
}

func (c capabilityChannel) setOS(ctx context.Context, t *testing.T, version any) {
	t.Helper()
	if _, err := c.harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET os_version=$1 WHERE device_channel_id='declarative-engine'`, version); err != nil {
		t.Fatal(err)
	}
}

func (c capabilityChannel) recomputeFailed(ctx context.Context, t *testing.T) bool {
	t.Helper()
	var failed bool
	if err := c.harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_status_ingest WHERE enrolment_id=$1 AND manifest_recompute_failed_at IS NOT NULL)`, c.id).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	return failed
}

// An unknown operating system version is no verdict on the declaration. A
// listed revision stays listed and served, with other declarations assigned or
// with none, and a write for a channel with nothing assigned still succeeds.
func TestServerCapabilitiesStandWhileTheTargetIsUnknown(t *testing.T) {
	ctx := context.Background()
	const exact = `{"Version":"1.0.0","SupportedFeatures":{}}`
	organisation := func(c capabilityChannel) SaveRequest {
		return SaveRequest{DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: "com.example.organisation", Payload: []byte(`{"Name":"Example"}`), EnrolmentIDs: []uuid.UUID{c.id}}
	}
	for _, assigned := range []bool{false, true} {
		name := "nothing assigned"
		if assigned {
			name = "another declaration assigned"
		}
		t.Run(name, func(t *testing.T) {
			c := newCapabilityChannel(ctx, t)
			if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`))); err != nil {
				t.Fatal(err)
			}
			var declaration uuid.UUID
			if assigned {
				var err error
				if declaration, err = c.engine.Save(ctx, organisation(c)); err != nil {
					t.Fatal(err)
				}
			}
			token := c.requireServed(ctx, t, exact)
			c.setOS(ctx, t, nil)
			c.requireListed(ctx, t, "read", token, exact)
			// Unavailable to a read, which keeps the manifest, and not to a write.
			queries := mdmdb.New(c.harness.ApplicationPool())
			if _, err := readServedEligibility(ctx, queries, pgconv.ZeroToNullUUID(c.id)); !errors.Is(err, errEligibilityUnavailable) {
				t.Fatalf("served eligibility error = %v", err)
			}
			if _, err := readEligibility(ctx, queries, pgconv.ZeroToNullUUID(c.id)); err != nil {
				t.Fatalf("write eligibility error = %v", err)
			}
			// The sweep is a write: it must neither withdraw the revision nor, with
			// nothing assigned to judge, fail.
			if err := c.engine.ReconcileStatusSubscriptions(ctx); err != nil {
				t.Fatal(err)
			}
			c.requireListed(ctx, t, "sweep", token, exact)
			if !assigned && c.recomputeFailed(ctx, t) {
				t.Fatal("the sweep recorded a failure for a channel with nothing assigned")
			}
			if assigned {
				// Withdrawing the last assignment is a write with nothing left.
				if err := c.engine.Unassign(ctx, declaration, c.id); err != nil {
					t.Fatalf("unassign: %v", err)
				}
				c.requireListed(ctx, t, "unassign", token, exact)
			}
			// A build that supports more cannot revise what it cannot judge, and
			// the earlier payload is not stored to serve.
			setServerFeatures(t, map[string]serverFeature{"com.example.feature": {}})
			if err := c.engine.ReconcileStatusSubscriptions(ctx); err != nil {
				t.Fatal(err)
			}
			if c.listed(ctx, t) != token {
				t.Fatal("an unjudged channel was revised or withdrawn")
			}
			// A known version is a verdict again, for and against.
			c.setOS(ctx, t, "26.0")
			if c.requireServed(ctx, t, `{"Version":"1.0.0","SupportedFeatures":{"com.example.feature":{}}}`) == token {
				t.Fatal("a known target did not revise the declaration")
			}
			c.setOS(ctx, t, "12.6")
			c.requireWithheld(ctx, t, "below Apple's floor")
		})
	}
	t.Run("never listed", func(t *testing.T) {
		c := newCapabilityChannel(ctx, t)
		if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
			t.Fatal(err)
		}
		c.setOS(ctx, t, nil)
		if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`))); err != nil {
			t.Fatal(err)
		}
		c.requireWithheld(ctx, t, "unknown version")
		if c.recomputeFailed(ctx, t) {
			t.Fatal("a channel with nothing assigned could not be recomputed")
		}
	})
}

// With nothing but unknown declaration types assigned there is no verdict to act
// on. The derived row is not one: the last evaluated manifest still stands.
func TestServerCapabilitiesDoNotHideAnUnjudgeableManifest(t *testing.T) {
	ctx := context.Background()
	c := newCapabilityChannel(ctx, t)
	if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, `{}`))); err != nil {
		t.Fatal(err)
	}
	stored, err := c.engine.Save(ctx, SaveRequest{DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: "com.example.organisation", Payload: []byte(`{"Name":"Example"}`), EnrolmentIDs: []uuid.UUID{c.id}})
	if err != nil {
		t.Fatal(err)
	}
	before := c.manifest(ctx, t)
	if len(before.Declarations.Management) != 2 {
		t.Fatalf("management items = %+v", before.Declarations.Management)
	}
	unknown := insertUnvalidatedDeclaration(ctx, t, c.harness, "management", "com.apple.management.not-in-the-schema", "com.example.unknown", []byte(`{}`))
	if _, err := c.harness.MigrationPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET declaration_id=$1 WHERE declaration_id=$2`, unknown, stored); err != nil {
		t.Fatal(err)
	}
	after := c.manifest(ctx, t)
	if after.DeclarationsToken != before.DeclarationsToken || len(after.Declarations.Management) != 2 {
		t.Fatalf("an unjudgeable set replaced the manifest: %+v", after)
	}
	c.requireListed(ctx, t, "unknown types only", managementToken(t, before), `{"Version":"1.0.0","SupportedFeatures":{}}`)
	if err := c.engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.recomputeFailed(ctx, t) {
		t.Fatal("the sweep did not escalate a set of unknown types")
	}
	if got := c.manifest(ctx, t); got.DeclarationsToken != before.DeclarationsToken {
		t.Fatalf("the sweep replaced the manifest: %+v", got)
	}
	// A revision the manifest does not list is not served ahead of it.
	setServerFeatures(t, map[string]serverFeature{"com.example.feature": {}})
	if _, err := c.engine.Serve(ctx, declarativeRequest(c.id, "declaration/management/"+serverCapabilitiesIdentifier, nil)); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("unlisted revision fetch error = %v, want ErrDeclarationNotFound", err)
	}
}

// The payload is not stored, so before a re-enrolled client's first report the
// listed revision is found again from the server's own features: exactly the
// features the earlier client had negotiated.
func TestServerCapabilitiesStandExactlyAfterReenrolment(t *testing.T) {
	ctx := context.Background()
	setServerFeatures(t, map[string]serverFeature{
		"com.example.plain":  {parameters: map[string]any{"parameter1": 1}},
		"com.example.first":  {negotiated: true},
		"com.example.second": {negotiated: true, parameters: map[string]any{"level": "two"}},
		"com.example.third":  {negotiated: true},
	})
	for _, test := range []struct{ name, client, payload string }{
		{"none negotiated", `{}`, `{"Version":"1.0.0","SupportedFeatures":{"com.example.plain":{"parameter1":1}}}`},
		{"one negotiated", `{"com.example.second":{}}`, `{"Version":"1.0.0","SupportedFeatures":{"com.example.plain":{"parameter1":1},"com.example.second":{"level":"two"}}}`},
		{"all negotiated", `{"com.example.first":{},"com.example.second":{},"com.example.third":{},"com.example.other":{}}`, `{"Version":"1.0.0","SupportedFeatures":{"com.example.first":{},"com.example.plain":{"parameter1":1},"com.example.second":{"level":"two"},"com.example.third":{}}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newCapabilityChannel(ctx, t)
			if err := c.engine.Enable(ctx, c.id, "capability-test"); err != nil {
				t.Fatal(err)
			}
			if err := serveStatus(ctx, t, c.engine, c.id, capabilitiesReport(clientCapabilities(`["1.0.0"]`, test.client))); err != nil {
				t.Fatal(err)
			}
			token := c.requireServed(ctx, t, test.payload)
			if _, err := c.harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='declarative-engine'`); err != nil {
				t.Fatal(err)
			}
			c.requireListed(ctx, t, "re-enrolment", token, test.payload)
		})
	}
}

// A payload stored with an empty key before that was refused neither blocks
// enabling the channel nor assigning the declaration. Only a new save is refused.
func TestStoredEmptyPayloadKeyBlocksOnlyANewSave(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newOperatorFixture(t, true)
	s := newOperatorFixtureService(f)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	for identifier, stored := range map[string]struct{ kind, payload string }{
		"com.example.properties":   {"com.apple.management.properties", `{"":true,"groups":["teacher"]}`},
		"com.example.organisation": {"com.apple.management.organization-info", `{"":true,"Name":"Example"}`},
	} {
		id := insertUnvalidatedDeclaration(ctx, t, f.harness, "management", stored.kind, identifier, []byte(stored.payload))
		if _, err := s.Assign(ctx, f.session, id.String(), f.enrolmentA.String(), "empty-key-"+identifier); err != nil {
			t.Fatalf("%s: assign error = %v", identifier, err)
		}
		if _, err := s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id.String(), DeclarationClass: "management", DeclarationType: stored.kind, Identifier: identifier, Payload: []byte(`{"":false,"Name":"Another"}`)}, "empty-key-save-"+identifier); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%s: revision error = %v", identifier, err)
		}
	}
	if err := engine.Enable(ctx, f.enrolmentA, "empty-key-test"); err != nil {
		t.Fatalf("enable: %v", err)
	}
	// A corrected revision is the way out of it.
	var organisation string
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM mdm_declarations WHERE identifier='com.example.organisation'`).Scan(&organisation); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: organisation, DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: "com.example.organisation", Payload: []byte(`{"Name":"Example"}`)}, "empty-key-repair-save"); err != nil {
		t.Fatalf("repair: %v", err)
	}
}
