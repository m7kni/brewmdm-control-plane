package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type ordinaryDDMHTTPWitness struct {
	active atomic.Bool
	short  atomic.Bool
	done   chan struct{}
	logs   bytes.Buffer
}

func (w *ordinaryDDMHTTPWitness) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(wr http.ResponseWriter, r *http.Request) {
		if !w.active.Load() {
			next.ServeHTTP(wr, r)
			return
		}
		defer func() { w.done <- struct{}{} }()
		if w.short.Load() {
			wr = ordinaryDDMShortWriter{wr}
		}
		ctx := obs.WithLogger(r.Context(), slog.New(slog.NewJSONHandler(&w.logs, nil)))
		next.ServeHTTP(wr, r.WithContext(ctx))
	})
}

type ordinaryDDMShortWriter struct{ http.ResponseWriter }

func (w ordinaryDDMShortWriter) Write(body []byte) (int, error) {
	return w.ResponseWriter.Write(body[:len(body)-1])
}

type ordinaryDDMQueryWitness struct {
	contacts, dispatches, renders, confirmations, orderedCommits int
	last                                                         string
}

func (w *ordinaryDDMQueryWitness) observe(sql string) {
	kind := "other"
	switch {
	case strings.Contains(sql, "INSERT INTO mdm_enrolment_connects"):
		w.contacts++
	case strings.Contains(sql, "INSERT INTO mdm_declaration_dispatches"):
		w.dispatches++
	case strings.Contains(sql, "FROM device_details WHERE device_id=$1"):
		w.renders++
	case strings.Contains(sql, "-- name: GetMDMDeclarationStatusSigner"):
		kind = "signer"
	case strings.Contains(sql, "FROM custom_attribute_state WHERE singleton FOR SHARE NOWAIT"):
		if w.last == "signer" {
			kind = "ordered-confirmation"
		}
		w.confirmations++
	case strings.EqualFold(sql, "commit") && w.last == "ordered-confirmation":
		w.orderedCommits++
	}
	w.last = kind
}

func testOrdinaryDDMPublication(t *testing.T, graph *ownedCheckinGraph, engine *declarative.PostgresEngine, httpWitness *ordinaryDDMHTTPWitness, enrolment uuid.UUID) {
	t.Helper()
	const (
		orgType      = "com.apple.management.organization-info"
		relayType    = "com.apple.configuration.network.relay"
		reportName   = "com.example.ddm-ordinary-report"
		adminName    = "com.example.ddm-admin-source"
		scriptName   = "com.example.ddm-script-refusal"
		relayName    = "com.example.ddm-ordinary-protected"
		reportPath   = "declaration/management/" + reportName
		adminPath    = "declaration/management/" + adminName
		scriptPath   = "declaration/management/" + scriptName
		relayPath    = "declaration/configuration/" + relayName
		department   = "fixture-ddm-department"
		reportA      = "fixture-ddm-report-alpha"
		reportB      = "fixture-ddm-report-bravo"
		adminA       = "fixture-ddm-admin-alpha"
		adminB       = "fixture-ddm-admin-bravo"
		scriptValue  = "fixture-ddm-script-value"
		headerValue  = "fixture-ddm-protected-header"
		detailsQuery = "FROM device_details WHERE device_id=$1"
		busyLog      = "custom attribute publication still busy; retry next cycle"
	)
	f := graph.f
	pool := f.h.ApplicationPool()
	fixture := f.h.MigrationPool()
	owner := reenrolmentOwner(t, &policyFixture{h: f.h, ctx: f.ctx})
	first, second := uuid.New(), uuid.New()
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := fixture.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal("could not change synthetic publication precondition")
		}
	}
	for _, endpoint := range []struct {
		id   uuid.UUID
		name string
	}{
		{first, "DDM publication fixture A"},
		{second, "DDM publication fixture B"},
	} {
		exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, endpoint.id, endpoint.name, owner.UserID)
		exec(t, `INSERT INTO device_details(device_id,department,updated_by_user_id,updated_at) VALUES($1,$2,$3,clock_timestamp())`, endpoint.id, department, owner.UserID)
	}
	exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), f.channel, first, make([]byte, 32))
	reportID, adminID, scriptID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	definitions := []customattribute.Definition{
		{DefinitionID: reportID, Name: "Reported", ValueType: "string"},
		{DefinitionID: adminID, Name: "Admin", ValueType: "string", AdminSet: true},
		{DefinitionID: scriptID, Name: "Scripted", ValueType: "string", Script: &customattribute.Script{RunAs: "root", Interpreter: "bash", Body: ":"}},
	}
	attributes := customattribute.NewService(pool)
	published, err := attributes.Create(f.ctx, owner, 0, definitions)
	if err != nil {
		t.Fatalf("could not publish fixture definitions: %v", err)
	}
	// Seed a current, successful result without running any script.
	if err := attributes.ApplyScriptResult(f.ctx, first.String(), customattribute.ScriptResult{
		DefinitionID: scriptID, ScriptRevision: 1, ValueType: "string", Value: scriptValue, StartedAt: published.IssuedAt,
	}); err != nil {
		t.Fatal("could not seed current script result")
	}
	collected := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	report := func(ctx context.Context, endpoint uuid.UUID, value string) error {
		collected = collected.Add(time.Second)
		values := []protocol.CustomAttributeValueV1{}
		if value != "" {
			values = append(values, protocol.CustomAttributeValueV1{DefinitionID: reportID, ValueType: "string", Value: value})
		}
		raw, err := json.Marshal(protocol.CustomAttributeValuesV1{
			HashRevision: "brewmdm.custom-attribute-values/v1", CollectedAt: collected.Format(time.RFC3339), Values: values,
		})
		if err != nil {
			return err
		}
		return attributes.Report(ctx, endpoint.String(), raw)
	}
	setAdmin := func(ctx context.Context, value json.RawMessage) error {
		return attributes.SetAdminValue(ctx, owner, customattribute.AdminValueChange{
			SubjectKind: "endpoint", DeviceID: first.String(), DefinitionID: adminID, Value: value,
		})
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal("competing synthetic write did not commit")
		}
	}
	must(t, report(f.ctx, first, reportA))
	must(t, report(f.ctx, second, reportB))
	must(t, setAdmin(f.ctx, json.RawMessage(`"`+adminA+`"`)))
	var generation uuid.UUID
	must(t, pool.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, f.channel).Scan(&generation))
	digest := sha256.Sum256(f.cert.Raw)

	// Escaped braces must be routed by the decoded lookup, not by raw text.
	template := `\u007b\u007bcustom_attribute:` + reportID + `}} {{department}}`
	save := func(t *testing.T, identifier, name string) uuid.UUID {
		t.Helper()
		id, err := engine.Save(f.ctx, declarative.SaveRequest{
			DeclarationClass: "management", DeclarationType: orgType, Identifier: identifier,
			Payload: []byte(`{"Name":"` + name + `"}`), EnrolmentIDs: []uuid.UUID{enrolment},
		})
		must(t, err)
		return id
	}
	reportDeclaration := save(t, reportName, template)
	save(t, adminName, `{{custom_attribute:`+adminID+`}} {{department}}`)
	save(t, scriptName, `{{custom_attribute:`+scriptID+`}}`)

	request := func(ctx context.Context, endpoint string) signedReply {
		return runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint})
	}
	httpWitness.done = make(chan struct{}, 1)
	fetch := func(t *testing.T, endpoint string, short bool) (signedReply, ordinaryDDMQueryWitness) {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		defer cancel()
		var queries ordinaryDDMQueryWitness
		f.queries.observeSQL(queries.observe)
		defer f.queries.observeSQL(nil)
		httpWitness.logs.Reset()
		httpWitness.short.Store(short)
		httpWitness.active.Store(true)
		defer httpWitness.active.Store(false)
		reply := request(ctx, endpoint)
		select {
		case <-httpWitness.done:
		case <-ctx.Done():
			t.Fatal("signed publication request did not finish")
		}
		if queries.contacts != 1 {
			t.Fatalf("one fetch recorded %d contacts; want 1", queries.contacts)
		}
		for _, marker := range []string{f.channel, enrolment.String(), first.String(), second.String(), reportID, adminID, scriptID,
			reportName, adminName, scriptName, relayName, reportA, reportB, adminA, adminB, department, scriptValue, headerValue, "{{"} {
			if strings.Contains(httpWitness.logs.String(), marker) {
				t.Fatal("diagnostics disclosed a synthetic identifier, input, or value")
			}
		}
		return reply, queries
	}
	refuse := func(t *testing.T, reply signedReply, queries ordinaryDDMQueryWitness, status int) {
		t.Helper()
		if reply.err != nil || reply.status != status || len(reply.body) != 0 || queries.dispatches != 0 {
			t.Fatalf("want empty HTTP %d and no dispatch; got HTTP %d, body present=%t, dispatch attempts=%d", status, reply.status, len(reply.body) != 0, queries.dispatches)
		}
	}
	served := func(t *testing.T, reply signedReply, queries ordinaryDDMQueryWitness, kind, identifier, field, value string) {
		t.Helper()
		var got struct {
			Type, Identifier, ServerToken string
			Payload                       map[string]json.RawMessage
		}
		if reply.err != nil || reply.status != http.StatusOK || reply.contentType != "application/json" ||
			json.Unmarshal(reply.body, &got) != nil || got.Type != kind || got.Identifier != identifier || got.ServerToken == "" {
			t.Fatalf("signed declaration did not return valid JSON (HTTP %d)", reply.status)
		}
		var rendered string
		if json.Unmarshal(got.Payload[field], &rendered) != nil || rendered != value+" "+department {
			t.Fatalf("signed declaration did not contain the new value alone (retained A=%t; no payload shown)", strings.Contains(rendered, reportA))
		}
		if queries.dispatches != 1 || queries.orderedCommits != 1 {
			t.Fatalf("expected one signer-confirm-commit and dispatch; got %d and %d", queries.orderedCommits, queries.dispatches)
		}
	}
	withChange := func(t *testing.T, endpoint, marker string, change func(context.Context) error) (signedReply, ordinaryDDMQueryWitness) {
		t.Helper()
		committed := make(chan error, 1)
		f.queries.arm(marker, func(ctx context.Context) { committed <- change(ctx) })
		defer f.queries.arm("", nil)
		reply, queries := fetch(t, endpoint, false)
		select {
		case err := <-committed:
			must(t, err)
		default:
			t.Fatal("signed fetch never reached the required overlap")
		}
		return reply, queries
	}

	t.Run("A_to_B", func(t *testing.T) {
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error { return report(ctx, first, reportB) })
		served(t, reply, queries, orgType, reportName, "Name", reportB)
		if queries.renders != 2 {
			t.Fatalf("changed report did not reselect and render once: renders=%d", queries.renders)
		}
		var storedName string
		var sameTarget bool
		must(t, pool.QueryRow(f.ctx, `SELECT r.payload->>'Name', (dsp.sent_at IS NOT NULL AND device.authentication_generation=$3 AND EXISTS (
 SELECT 1 FROM mdm_certificate_auth_associations WHERE device_channel_id=e.device_channel_id AND certificate_sha256=$4
) AND EXISTS (SELECT 1 FROM mdm_agent_device_correlations WHERE device_channel_id=e.device_channel_id AND agent_device_id=$5 AND status='verified'))
FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
JOIN mdm_declaration_assignments a ON a.declaration_id=d.id
JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices device USING(device_channel_id)
JOIN mdm_declaration_dispatches dsp ON dsp.assignment_id=a.id AND dsp.revision_id=r.id AND dsp.authentication_generation=$3
WHERE d.id=$1 AND e.id=$2 AND e.device_channel_id=$6`, reportDeclaration, enrolment, generation, digest[:], first, f.channel).Scan(&storedName, &sameTarget))
		if storedName != "{{custom_attribute:"+reportID+"}} {{department}}" || !sameTarget {
			t.Fatal("delivery did not preserve the stored template, admission, or association")
		}
	})
	t.Run("report_omission", func(t *testing.T) {
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error { return report(ctx, first, "") })
		refuse(t, reply, queries, http.StatusServiceUnavailable)
	})
	must(t, report(f.ctx, first, reportB))
	t.Run("admin_replace_and_clear", func(t *testing.T) {
		reply, queries := withChange(t, adminPath, detailsQuery, func(ctx context.Context) error { return setAdmin(ctx, json.RawMessage(`"`+adminB+`"`)) })
		served(t, reply, queries, orgType, adminName, "Name", adminB)
		reply, queries = withChange(t, adminPath, detailsQuery, func(ctx context.Context) error { return setAdmin(ctx, json.RawMessage(`null`)) })
		refuse(t, reply, queries, http.StatusServiceUnavailable)
	})
	must(t, setAdmin(f.ctx, json.RawMessage(`"`+adminB+`"`)))
	t.Run("republished_definition_same_value", func(t *testing.T) {
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error {
			next, err := attributes.Create(ctx, owner, published.Revision, definitions)
			published = next
			return err
		})
		served(t, reply, queries, orgType, reportName, "Name", reportB)
		if queries.renders != 2 || queries.confirmations != 2 {
			t.Fatal("unchanged text bypassed reselection after definition publication")
		}
	})
	t.Run("current_script_refused", func(t *testing.T) {
		reply, queries := fetch(t, scriptPath, false)
		refuse(t, reply, queries, http.StatusServiceUnavailable)
	})

	for _, tc := range []struct {
		name, sql, path, id, value string
		args                       []any
	}{
		{"report_value", `SELECT 1 FROM custom_attribute_values WHERE device_id=$1 AND definition_id=$2 FOR UPDATE`, reportPath, reportName, reportB, []any{first, reportID}},
		{"report_head", `SELECT 1 FROM custom_attribute_reports WHERE device_id=$1 FOR UPDATE`, reportPath, reportName, reportB, []any{first}},
		{"admin_value", `SELECT 1 FROM custom_attribute_admin_values WHERE subject_kind='endpoint' AND subject_id=$1 AND definition_id=$2 FOR UPDATE`, adminPath, adminName, adminB, []any{first, adminID}},
		{"singleton", `SELECT 1 FROM custom_attribute_state WHERE singleton FOR UPDATE`, reportPath, reportName, reportB, nil},
	} {
		t.Run("busy_"+tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
			defer cancel()
			holder, err := pool.Begin(ctx)
			must(t, err)
			defer func() { _ = holder.Rollback(ctx) }()
			var held int
			must(t, holder.QueryRow(ctx, tc.sql, tc.args...).Scan(&held))
			reply, queries := fetch(t, tc.path, false)
			refuse(t, reply, queries, http.StatusServiceUnavailable)
			if queries.renders != 5 || strings.Count(httpWitness.logs.String(), busyLog) != 1 ||
				!strings.Contains(httpWitness.logs.String(), `"decision":"declarative-delivery"`) {
				t.Fatalf("expected five fresh attempts and one unavailable warning; got %d attempts", queries.renders)
			}
			must(t, holder.Rollback(ctx))
			reply, queries = fetch(t, tc.path, false)
			served(t, reply, queries, orgType, tc.id, "Name", tc.value)
		})
	}

	t.Run("short_write_no_dispatch", func(t *testing.T) {
		reply, queries := fetch(t, reportPath, true)
		if reply.err != nil || reply.status != http.StatusOK || len(reply.body) == 0 || json.Valid(reply.body) || queries.orderedCommits != 1 || queries.dispatches != 0 {
			t.Fatal("short transport write did not discard dispatch evidence for the committed response")
		}
	})
	t.Run("protected_render", func(t *testing.T) {
		// This fixture's base Mac predates Relay support.
		exec(t, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, f.channel)
		requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status",
			"Data": []byte(`{"StatusItems":{"management.client-capabilities":{"supported-versions":["1.0.0"],"supported-payloads":{"declarations":{"configurations":["` + relayType + `"],"management":["` + orgType + `"]}}}},"Errors":[]}`)}, http.StatusOK)
		author := declarative.NewOperatorService(f.pool, audit.NewPostgresAppender(), true).WithProtectedValueCustody(f.manager)
		result, err := author.Save(f.ctx, owner, declarative.OperatorSaveRequest{
			DeclarationClass: "configuration", DeclarationType: relayType, Identifier: relayName,
			Payload:      []byte(`{"VisibleName":"` + template + `","Relays":[{"HTTP3RelayURL":"https://relay.example.test/"}]}`),
			EnrolmentIDs: []string{enrolment.String()}, ProtectedValues: []declarative.ProtectedValueInput{{Header: "Authorization", Value: headerValue}},
		}, "ddm-publication-relay-fixture")
		if err != nil || result.Status != http.StatusOK {
			t.Fatalf("synthetic protected relay save did not succeed: status=%d", result.Status)
		}
		must(t, report(f.ctx, first, reportA))
		reply, queries := withChange(t, relayPath, detailsQuery, func(ctx context.Context) error { return report(ctx, first, reportB) })
		served(t, reply, queries, relayType, relayName, "VisibleName", reportB)
		if !bytes.Contains(reply.body, []byte(headerValue)) {
			t.Fatal("protected material no longer resolves on the protected path")
		}
	})
	t.Run("subject_change_with_identical_values", func(t *testing.T) {
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error {
			// Fixture-only movement behind the cached target; both endpoints
			// have the same ordinary text. The resolved subject must still match.
			_, err := fixture.Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, f.channel, second)
			return err
		})
		refuse(t, reply, queries, http.StatusNotFound)
	})
	exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, f.channel, first)
	t.Run("subject_change_between_attempts", func(t *testing.T) {
		must(t, report(f.ctx, first, reportA))
		moved := make(chan error, 1)
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error {
			if err := report(ctx, first, reportB); err != nil {
				return err
			}
			f.queries.arm("SELECT device_channel_id FROM mdm_enrolments WHERE id=$1", func(ctx context.Context) {
				moved <- pgx.BeginFunc(ctx, fixture, func(tx pgx.Tx) error {
					if err := mdmboundary.LockCorrelationChange(ctx, tx, f.channel, &second); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, f.channel, second)
					return err
				})
			})
			return nil
		})
		select {
		case err := <-moved:
			must(t, err)
		default:
			t.Fatal("decision did not start a fresh target selection after report movement")
		}
		refuse(t, reply, queries, http.StatusNotFound)
	})
	exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, f.channel, first)
	t.Run("generation_change_between_attempts", func(t *testing.T) {
		must(t, report(f.ctx, first, reportA))
		moved := make(chan error, 1)
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error {
			if err := report(ctx, first, reportB); err != nil {
				return err
			}
			f.queries.arm("SELECT device_channel_id FROM mdm_enrolments WHERE id=$1", func(ctx context.Context) {
				moved <- pgx.BeginFunc(ctx, fixture, func(tx pgx.Tx) error {
					if err := mdmboundary.LockDeviceChannel(ctx, tx, f.channel); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, f.channel)
					return err
				})
			})
			return nil
		})
		select {
		case err := <-moved:
			must(t, err)
		default:
			t.Fatal("decision did not start a fresh target selection after report movement")
		}
		refuse(t, reply, queries, http.StatusNotFound)
	})
	exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, f.channel, generation)
	t.Run("definition_retired", func(t *testing.T) {
		reply, queries := withChange(t, reportPath, detailsQuery, func(ctx context.Context) error {
			_, err := attributes.Create(ctx, owner, published.Revision, definitions[1:])
			return err
		})
		refuse(t, reply, queries, http.StatusServiceUnavailable)
	})
	t.Run("signer_expires_before_publish", func(t *testing.T) {
		reply, queries := withChange(t, adminPath, detailsQuery, func(ctx context.Context) error {
			_, err := fixture.Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()-interval '1 second' WHERE certificate_sha256=$1`, digest[:])
			return err
		})
		refuse(t, reply, queries, http.StatusNotFound)
		if queries.confirmations != 0 {
			t.Fatal("publication was confirmed before the final signer check")
		}
	})
}
