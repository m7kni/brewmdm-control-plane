package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The nested values follow Apple's pinned test.* schemas. No device supplied them.
func TestIsolatedAppleTestStatusSubscription(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeclarativeEngineHarness(t)
	pool := h.ApplicationPool()
	engine := NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	queries := mdmdb.New(pool)

	const values = `{
		"array-value":[{"key1":"first","key2":"optional"},{"key1":"second"}],
		"boolean-value":false,
		"dictionary-value":{"key1":"required","key2":"optional"},
		"error-value":"error-value",
		"integer-value":-37,
		"real-value":1.25,
		"string-value":"synthetic string"
	}`
	var expected map[string]json.RawMessage
	if err := json.Unmarshal([]byte(values), &expected); err != nil || len(expected) != 7 {
		t.Fatalf("fixture has %d test statuses, want seven: %v", len(expected), err)
	}
	testNames := make([]string, 0, len(expected))
	for name := range expected {
		testNames = append(testNames, "test."+name)
	}
	slices.Sort(testNames)
	ordinaryNames := []string{"device.operating-system.version", "diskmanagement.filevault.enabled"}
	advertised := slices.Concat(ordinaryNames, testNames, []string{
		"enhanced-logging.applecare-token", "mdm.push-magic", "mdm.push-token", "unowned.extension",
	})
	advertisedJSON, err := json.Marshal(advertised)
	if err != nil {
		t.Fatal(err)
	}
	capabilities := `{"StatusItems":{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":` + string(advertisedJSON) + `}}}},"Errors":[]}`

	serve := func(request Request) []byte {
		t.Helper()
		response, err := engine.Serve(ctx, request)
		if err != nil {
			t.Fatalf("serve %s on %s: %v", request.Endpoint, request.Channel.DeviceChannelID, err)
		}
		return response.Body
	}
	newChannel := func(channel string) (uuid.UUID, func(endpoint, report string) Request) {
		t.Helper()
		id := seedOperatorTarget(t, h, channel)
		if err := engine.Enable(ctx, id, "isolated-status-fixture"); err != nil {
			t.Fatal(err)
		}
		request := func(endpoint, report string) Request {
			request := declarativeRequest(id, endpoint, []byte(report))
			request.Channel.NormalisedID, request.Channel.DeviceChannelID = channel, channel
			return request
		}
		serve(request(endpointStatus, capabilities))
		return id, request
	}
	isolatedID, isolated := newChannel("isolated-status")
	ordinaryID, ordinary := newChannel("ordinary-status")
	identifier := statusSubscriptionPrefix + isolatedID.String()

	readSubscription := func(request func(string, string) Request, want []string) string {
		t.Helper()
		index := request(endpointDeclarationItems, "")
		var manifest Manifest
		if err := json.Unmarshal(serve(index), &manifest); err != nil {
			t.Fatal(err)
		}
		configurations, activations := manifest.Declarations.Configurations, manifest.Declarations.Activations
		id := statusSubscriptionPrefix + index.EnrolmentID.String()
		if manifest.DeclarationsToken == "" || len(configurations) != 1 || configurations[0].Identifier != id || len(activations) != 1 || activations[0].Identifier != id+".activation" {
			t.Fatalf("manifest did not list just the expected subscription pair: %+v", manifest)
		}
		for _, declaration := range []struct {
			class, kind string
			listing     Item
		}{
			{"configuration", statusSubscriptionType, configurations[0]},
			{"activation", "com.apple.activation.simple", activations[0]},
		} {
			var fetched struct {
				Type, Identifier, ServerToken string
				Payload                       json.RawMessage
			}
			body := serve(request("declaration/"+declaration.class+"/"+declaration.listing.Identifier, ""))
			if err := json.Unmarshal(body, &fetched); err != nil || fetched.Type != declaration.kind || fetched.Identifier != declaration.listing.Identifier || fetched.ServerToken != declaration.listing.ServerToken {
				t.Fatalf("fetched %s does not match listing: %s (%v)", declaration.class, body, err)
			}
			if declaration.class == "configuration" {
				if got := subscribedNames(t, fetched.Payload); !slices.Equal(got, want) {
					t.Fatalf("served subscription = %v, want %v", got, want)
				}
			} else if !sameDocumentPayload(fetched.Payload, `{"StandardConfigurations":["`+id+`"]}`) {
				t.Fatalf("activation does not reference its subscription: %s", fetched.Payload)
			}
		}
		return manifest.DeclarationsToken
	}
	ordinaryToken := readSubscription(ordinary, ordinaryNames)

	// The automatic producer quite deliberately cannot author this revision.
	// Seed only the isolated enrolment's configuration in the disposable DB,
	// then evaluate the existing pair without asking the producer to replace it.
	var payload struct{ StatusItems []struct{ Name string } }
	for _, name := range testNames {
		payload.StatusItems = append(payload.StatusItems, struct{ Name string }{name})
	}
	configuration, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := queries.WithTx(tx)
		declaration, err := q.GetMDMDeclarationOperatorByIdentifier(ctx, identifier)
		if err != nil {
			return err
		}
		revision := pgconv.ZeroToNullUUID(uuid.New())
		if _, err := q.CreateMDMDeclarationRevision(ctx, mdmdb.CreateMDMDeclarationRevisionParams{ID: revision, DeclarationID: declaration.ID, Payload: configuration}); err != nil {
			return err
		}
		if _, err := q.SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{DeclarationID: declaration.ID, RevisionID: revision}); err != nil {
			return err
		}
		return evaluateManifest(ctx, q, pgconv.ZeroToNullUUID(isolatedID), false)
	}); err != nil {
		t.Fatalf("seed isolated subscription revision: %v", err)
	}
	readSubscription(isolated, testNames)

	serve(isolated(endpointStatus, `{"StatusItems":{"test":`+values+`},"Errors":[]}`))
	readTestFacts := func(id uuid.UUID) []byte {
		t.Helper()
		rows, err := queries.ListMDMDeclarativeReadStatusFacts(ctx, mdmdb.ListMDMDeclarativeReadStatusFactsParams{EnrolmentID: pgconv.ZeroToNullUUID(id), MaximumItems: 32})
		if err != nil {
			t.Fatal(err)
		}
		read := map[string]json.RawMessage{}
		for _, fact := range rows {
			if name, ok := strings.CutPrefix(fact.Path, "test."); ok {
				read[name] = fact.Value
			}
		}
		got, err := json.Marshal(read)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := readTestFacts(isolatedID); !sameDocumentPayload(got, values) {
		t.Fatalf("current test facts = %s, want %s", got, values)
	}

	// The item has a string wire value. An item error is carried in Errors,
	// where the accepted report retains its reasons.
	const errorReport = `{"StatusItems":{},"Errors":[{"StatusItem":"test.error-value","Reasons":[{"Code":"fixture-unavailable","Description":"Synthetic status error"}]}]}`
	serve(isolated(endpointStatus, errorReport))
	var persisted []byte
	if err := pool.QueryRow(ctx, `SELECT report.report
FROM mdm_declaration_status_ingest ingest
JOIN mdm_declaration_status_reports report ON report.id=ingest.last_applied_report_id AND report.enrolment_id=ingest.enrolment_id
WHERE ingest.enrolment_id=$1`, isolatedID).Scan(&persisted); err != nil || !sameDocumentPayload(persisted, errorReport) {
		t.Fatalf("applied error report = %s, err = %v", persisted, err)
	}

	for _, endpoint := range []string{"declaration/configuration/" + identifier, "declaration/activation/" + identifier + ".activation"} {
		if _, err := engine.Serve(ctx, ordinary(endpoint, "")); !errors.Is(err, ErrDeclarationNotFound) {
			t.Fatalf("ordinary enrolment fetching %s: %v", endpoint, err)
		}
	}
	if after := readSubscription(ordinary, ordinaryNames); after != ordinaryToken {
		t.Fatal("isolated subscription or report changed the ordinary declaration token")
	}
	if got := readTestFacts(ordinaryID); string(got) != "{}" {
		t.Fatalf("isolated report leaked into ordinary enrolment: %s", got)
	}
}
