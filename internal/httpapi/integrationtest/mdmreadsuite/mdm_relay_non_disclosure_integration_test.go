package mdmreadsuite

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestProtectedRelayOperatorReadsAndAuditExportDoNotDiscloseValues(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startMDMDeclarationSyncHarness(t)
	pool := h.ApplicationPool()
	owner := seedDeclarationsReader(ctx, t, h, 0, "owner")
	operator := seedDeclarationsReader(ctx, t, h, 1, "operator")
	if err := declarative.NewPostgresEngine(pool, false).Enable(ctx, owner.enrolment, owner.session.UserID); err != nil {
		t.Fatal(err)
	}
	seedNetworkAuthoringCapabilities(ctx, t, h, owner.enrolment)

	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	writer := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false).WithProtectedValueCustody(custody)
	reportSessions, err := httpapi.NewReportBrowserSessions(sessions, pool)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "protected-relay-test", Ready: mdmRouterReadiness{},
		Logger:              slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		MDMDeclarations:     &httpapi.MDMDeclarationRoutesConfig{Sessions: sessions, Authority: writer, Service: writer, ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMDeclarationsRead: &httpapi.MDMDeclarationsReadRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100},
		MDMBuilder:          &httpapi.MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin},
		AuditExport:         &httpapi.AuditExportRoutesConfig{Sessions: reportSessions, Service: exports, ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(identity mountedSyncIdentity, method, path, pattern, key string, input any, want int) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if input != nil {
			var err error
			body, err = json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
		}
		request := httptest.NewRequest(method, path, bytes.NewReader(body)).WithContext(ctx)
		request.Header = mountedSyncRequest(identity).Header
		request.Header.Del("Idempotency-Key")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if input == nil {
			request.Header.Del("Content-Type")
		}
		response := httptest.NewRecorder()
		logStart := logs.Len()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, response.Code, want)
		}
		if pattern == "" {
			pattern = request.URL.Path
		}
		requestID := response.Header().Get("X-Request-ID")
		completions := 0
		for line := range bytes.SplitSeq(logs.Bytes()[logStart:], []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var entry struct {
				Message   string `json:"msg"`
				RequestID string `json:"http.request.id"`
				Method    string `json:"http.request.method"`
				Route     string `json:"http.route"`
				Status    int    `json:"http.response.status_code"`
			}
			if err := json.Unmarshal(line, &entry); err != nil {
				t.Fatalf("%s %s: invalid structured log record", method, pattern)
			}
			if entry.Message == "brewmdm.http.request.completed" && requestID != "" && entry.RequestID == requestID &&
				entry.Method == method && entry.Route == pattern && entry.Status == want {
				completions++
			}
		}
		if completions != 1 {
			t.Fatalf("%s %s: captured %d matching request completion records, want one", method, pattern, completions)
		}
		return response
	}
	decode := func(surface string, body []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s: invalid response JSON", surface)
		}
	}

	const declarationsPath = "/api/v1/mdm/declarations"
	const identifier = "com.example.network.relay.non-disclosure"
	const relayType = "com.apple.configuration.network.relay"
	const eventType = string(audit.MDMDeclarationSaved)
	sentinels := [...]string{"SYNTHETIC-RELAY-FIXTURE-INITIAL", "SYNTHETIC-RELAY-FIXTURE-ROTATED"}
	type revisionEvidence struct {
		id, refID, eventID string
		receipt, auditData []byte
	}
	var evidence [len(sentinels)]revisionEvidence
	var declarationID string
	for i, sentinel := range sentinels {
		input := map[string]any{
			"class": "configuration", "type": relayType, "identifier": identifier,
			"payload":         base64.StdEncoding.EncodeToString([]byte(fixtureNetworkRelay)),
			"protectedValues": []map[string]any{{"relayIndex": 0, "header": "Authorization", "value": sentinel}},
		}
		key := "relay-non-disclosure-create"
		if i == 0 {
			input["enrolmentIds"] = []string{owner.enrolment.String()}
		} else {
			input["declarationId"] = declarationID
			input["enrolmentIds"] = []string{}
			key = "relay-non-disclosure-rotate"
		}
		step := &evidence[i]
		step.receipt = call(owner, http.MethodPost, declarationsPath, "", key, input, http.StatusOK).Body.Bytes()
		var receipt struct {
			DeclarationID string `json:"declarationId"`
			State         string `json:"state"`
		}
		decode("Owner save receipt", step.receipt, &receipt)
		if id, err := uuid.Parse(receipt.DeclarationID); err != nil || id == uuid.Nil || receipt.State != "saved" || (i > 0 && receipt.DeclarationID != declarationID) {
			t.Fatalf("save %d did not acknowledge the Relay declaration", i+1)
		}
		declarationID = receipt.DeclarationID

		// Identify the exact revision and audit event before reading any projection.
		// The fixture seeds neither. The persisted reference is the positive control
		// that this was a protected save, not a plain revision with nothing to hide.
		var reference string
		if err := pool.QueryRow(ctx, `SELECT r.id::text, r.payload #>> '{Relays,0,AdditionalHTTPHeaderFields,Authorization}'
			FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
			WHERE d.id=$1 AND d.identifier=$2`, declarationID, identifier).Scan(&step.id, &reference); err != nil {
			t.Fatalf("save %d: no persisted protected revision", i+1)
		}
		refID, ok := strings.CutPrefix(reference, auditexport.ProtectedReferencePrefix)
		if id, err := uuid.Parse(refID); !ok || err != nil || id == uuid.Nil {
			t.Fatalf("save %d: stored Relay header is not a protected reference", i+1)
		}
		step.refID = refID
		if err := pool.QueryRow(ctx, `SELECT id::text, data FROM audit_events
			WHERE event_type=$1 AND actor_user_id=$2 AND subject_id=$3
			AND data->>'declarationId'=$4 AND data->>'revisionId'=$5`, eventType, owner.session.UserID, owner.enrolment, declarationID, step.id).Scan(&step.eventID, &step.auditData); err != nil {
			t.Fatalf("save %d: no committed audit event for the exact revision", i+1)
		}
	}
	first, rotated := evidence[0], evidence[1]
	if first.id == rotated.id || first.refID == rotated.refID || first.eventID == rotated.eventID {
		t.Fatal("rotation did not create a distinct revision, protected reference and audit event")
	}
	checkNoDisclosure := func(surface string, body []byte) {
		t.Helper()
		text := strings.ToUpper(string(body))
		for _, forbidden := range []string{sentinels[0], sentinels[1], auditexport.ProtectedReferencePrefix, first.refID, rotated.refID} {
			if strings.Contains(text, strings.ToUpper(forbidden)) {
				t.Fatalf("%s disclosed a Relay sentinel or internal reference", surface)
			}
		}
	}
	for _, step := range evidence {
		checkNoDisclosure("Owner save receipt", step.receipt)
		checkNoDisclosure("committed save audit data", step.auditData)
	}
	get := func(identity mountedSyncIdentity, surface, path, pattern string, out any) {
		t.Helper()
		body := call(identity, http.MethodGet, path, pattern, "", nil, http.StatusOK).Body.Bytes()
		checkNoDisclosure(surface, body)
		decode(surface, body, out)
	}

	var list httpapi.MDMDeclarationsRead
	get(operator, "operator declaration list", declarationsPath, "", &list)
	if !slices.ContainsFunc(list.Items, func(item httpapi.MDMDeclarationRead) bool {
		return item.ID == declarationID && item.Identifier == identifier && item.RevisionID != nil && *item.RevisionID == rotated.id
	}) {
		t.Fatal("operator declaration list omitted the exact current Relay revision")
	}
	builderPath := "/api/v1/mdm/builder/declarations/" + declarationID + "/revisions"
	var history builderread.Revisions
	const builderPattern = "/api/v1/mdm/builder/declarations/{declarationId}/revisions"
	get(operator, "operator revision history", builderPath, builderPattern, &history)
	if history.Declaration.ID != declarationID || history.Declaration.Identifier != identifier || history.Status != "complete" || len(history.Revisions) != 2 ||
		!slices.ContainsFunc(history.Revisions, func(r builderread.Revision) bool { return r.ID == first.id && !r.Current }) ||
		!slices.ContainsFunc(history.Revisions, func(r builderread.Revision) bool { return r.ID == rotated.id && r.Current }) {
		t.Fatal("operator revision history omitted the exact initial and rotated Relay revisions")
	}
	var diff builderread.Diff
	get(operator, "operator metadata diff", builderPath+"/"+first.id+"/diff/"+rotated.id, builderPattern+"/{fromRevisionId}/diff/{toRevisionId}", &diff)
	if diff.Declaration.ID != declarationID || diff.From.ID != first.id || diff.To.ID != rotated.id || diff.Truncated ||
		len(diff.Changes) != 1 || diff.Changes[0].Path != "Relays" || diff.Changes[0].Change != "changed" {
		t.Fatal("operator diff did not report the Relay array change between the exact revisions")
	}

	// The ordinary Operator role has fleet.read, not audit.read or audit.export.
	// Use the Owner's paired browser proof for the separately authorised audit surfaces.
	var timeline auditexport.TimelinePage
	get(owner, "audit timeline", "/api/v1/audit-events/timeline?eventNames="+eventType, "", &timeline)
	matchesEvent := func(id, kind string, actor, subject *string, step revisionEvidence) bool {
		return id == step.eventID && kind == eventType && actor != nil && *actor == owner.session.UserID && subject != nil && *subject == owner.enrolment.String()
	}
	for _, step := range evidence {
		if !slices.ContainsFunc(timeline.Items, func(event auditexport.TimelineEvent) bool {
			return matchesEvent(event.ID, event.EventType, event.ActorUserID, event.SubjectID, step)
		}) {
			t.Fatal("audit timeline omitted an exact Owner save event")
		}
	}

	created := call(owner, http.MethodPost, "/api/v1/audit-events/export", "", "", map[string]any{
		"format": auditexport.JSON, "scope": auditexport.Scope{EventTypes: []string{eventType}},
	}, http.StatusCreated)
	artifactID := created.Header().Get("X-BrewMDM-Audit-Artifact-ID")
	if id, err := uuid.Parse(artifactID); err != nil || id == uuid.Nil {
		t.Fatal("export did not return a persisted artifact ID")
	}
	download := call(owner, http.MethodGet, "/api/v1/audit-events/exports/"+artifactID, "/api/v1/audit-events/exports/{artifactID}", "", nil, http.StatusOK)
	// The completion checks above prove the capture saw each mounted request.
	checkNoDisclosure("mounted request logs", logs.Bytes())
	checkNoDisclosure("created audit export", created.Body.Bytes())
	checkNoDisclosure("persisted audit export download", download.Body.Bytes())
	if download.Header().Get("X-BrewMDM-Audit-Artifact-ID") != artifactID || !bytes.Equal(created.Body.Bytes(), download.Body.Bytes()) {
		t.Fatal("download did not return the exact created audit artifact")
	}
	var artifact struct {
		RowCount  int                 `json:"rowCount"`
		Truncated bool                `json:"truncated"`
		Rows      []auditexport.Event `json:"rows"`
	}
	decode("persisted audit export download", download.Body.Bytes(), &artifact)
	if artifact.Truncated || artifact.RowCount != len(evidence) || len(artifact.Rows) != len(evidence) {
		t.Fatal("persisted export did not contain both save events")
	}
	for _, step := range evidence {
		if !slices.ContainsFunc(artifact.Rows, func(event auditexport.Event) bool {
			if !matchesEvent(event.ID, event.EventType, event.ActorUserID, event.SubjectID, step) {
				return false
			}
			var data struct {
				DeclarationID string `json:"declarationId"`
				RevisionID    string `json:"revisionId"`
			}
			decode("exported save event", event.Data, &data)
			return data.DeclarationID == declarationID && data.RevisionID == step.id
		}) {
			t.Fatal("persisted export omitted the exact event and declaration revision")
		}
	}
}
