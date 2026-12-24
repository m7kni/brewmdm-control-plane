package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Exercise the mounted result route, real resolver and command transaction with
// actual PostgreSQL. A success records execution only; neither failure nor an
// expiry during an observed attempt-lock wait may create source evidence.
func TestPackageSourceResultHTTPIntegration(t *testing.T) {
	for _, scenario := range []string{"accepted-replay", "failed", "expired-after-wait"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			h := startTapTransportSchema(t)
			token := bytes.Repeat([]byte{17}, 32)
			owner, ownerSession := seedTapTransportOwner(ctx, t, h)
			device, key, session := seedTapTransportEndpoint(ctx, t, h, owner, token)
			seedTapTransportPolicy(ctx, t, h, device, owner)
			service := command.NewStore(h.ApplicationPool())
			_, err := service.Create(ctx, command.CreateInput{OwnerUserID: owner, SessionID: ownerSession, IdempotencyDigest: tapTransportDigest("source-idem"), RequestFingerprint: tapTransportDigest("source-fp"), Operation: protocol.HomebrewPolicyOperationV1Install, Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"}, TargetEndpointIDs: []string{device}})
			if err != nil {
				t.Fatal(err)
			}
			binding := command.DeviceBinding{EndpointID: device, KeyID: key, SessionID: session}
			offer, err := service.NextOffer(ctx, binding)
			if err != nil {
				t.Fatal(err)
			}
			journal, pre := tapTransportEncodedDigest("source-journal"), tapTransportEncodedDigest("source-pre")
			now := uint64(time.Now().Unix()) // #nosec G115 -- current test wall clock is positive.
			if _, err := service.Acknowledge(ctx, binding, protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, AcknowledgedAt: now}); err != nil {
				t.Fatal(err)
			}
			if _, err := service.Start(ctx, binding, protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: pre, RequestedAt: now}); err != nil {
				t.Fatal(err)
			}
			outcome := "executed-contained"
			if scenario == "failed" {
				outcome = "target-denied"
			}
			report := tapTransportDigest("source-report")
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,outcome,compliance_status,accepted_at) VALUES($1,$2,$3,'install','formula','homebrew/core/sl',1,$4,$5,$6,$7,'compliant',clock_timestamp())`, device, offer.OperationID, report, offer.PolicyIdentity.AuthenticatedEnvelopeDigest, tapTransportEncodedDigest("source-plan"), pre, outcome); err != nil {
				t.Fatal(err)
			}
			result := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, ContainmentReportDigest: base64.RawURLEncoding.EncodeToString(report), CompletedAt: now, OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))}}
			router := chi.NewRouter()
			if err := Mount(router, Config{Resolver: NewPostgresAuthorityResolver(h.ApplicationPool()), Service: service, TrustDevice: func(context.Context, string) {}}); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(router)
			defer server.Close()
			client := &http.Client{Timeout: 20 * time.Second}
			defer client.CloseIdleConnections()
			raw, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			type response struct {
				status int
				body   []byte
				err    error
			}
			post := func() response {
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/agent/v1/operations/"+offer.OperationID+"/results", bytes.NewReader(raw))
				if err != nil {
					return response{err: err}
				}
				request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
				request.Header.Set("Content-Type", "application/json")
				res, err := client.Do(request)
				if err != nil {
					return response{err: err}
				}
				defer func() { _ = res.Body.Close() }()
				body, err := io.ReadAll(res.Body)
				return response{res.StatusCode, body, err}
			}
			if scenario == "expired-after-wait" {
				if _, err := h.AdminPool().Exec(ctx, `UPDATE device_sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`, session); err != nil {
					t.Fatal(err)
				}
				blocker, err := h.AdminPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = blocker.Rollback(context.Background()) }()
				if _, err := blocker.Exec(ctx, `SELECT 1 FROM operation_delivery_attempts WHERE id=$1 FOR UPDATE`, offer.DeliveryAttemptID); err != nil {
					t.Fatal(err)
				}
				pid := blocker.Conn().PgConn().PID()
				done := make(chan response, 1)
				go func() { done <- post() }()
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for {
					var waiting, live bool
					if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND wait_event_type='Lock'),(SELECT idle_expires_at>clock_timestamp() FROM device_sessions WHERE id=$2)`, pid, session).Scan(&waiting, &live); err != nil {
						t.Fatal(err)
					}
					if waiting {
						if !live {
							t.Fatal("session expired before HTTP result wait observed")
						}
						break
					}
					select {
					case res := <-done:
						t.Fatalf("HTTP result never waited: %#v", res)
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-ticker.C:
					}
				}
				for {
					var expired bool
					if err := h.AdminPool().QueryRow(ctx, `SELECT idle_expires_at<=clock_timestamp() FROM device_sessions WHERE id=$1`, session).Scan(&expired); err != nil {
						t.Fatal(err)
					}
					if expired {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-ticker.C:
					}
				}
				if err := blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case res := <-done:
					if res.err != nil || res.status != http.StatusUnauthorized {
						t.Fatalf("expired HTTP result=%#v", res)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				var state string
				var effects int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM operation_result_receipts)+(SELECT count(*) FROM operation_output_manifests)+(SELECT count(*) FROM homebrew_package_operation_evidence) FROM operation_targets WHERE operation_id=$1`, offer.OperationID).Scan(&state, &effects); err != nil || state != "running" || effects != 0 {
					t.Fatalf("expired producer state=%s effects=%d err=%v", state, effects, err)
				}
				t.Log("HTTP resolver admitted live authority; actual attempt wait crossed committed database expiry; no receipt, manifest or source evidence")
				return
			}
			first := post()
			replay := post()
			if first.err != nil || replay.err != nil || first.status != http.StatusOK || replay.status != http.StatusOK || !bytes.Equal(first.body, replay.body) {
				t.Fatalf("HTTP result/replay=%#v / %#v", first, replay)
			}
			receipt, err := protocol.DecodeOperationResultReceiptV1(first.body)
			if err != nil {
				t.Fatal(err)
			}
			expected, evidence := "succeeded", 1
			if scenario == "failed" {
				expected, evidence = "failed", 0
			}
			if receipt.TargetState != expected {
				t.Fatalf("HTTP receipt state=%s", receipt.TargetState)
			}
			resultDigest, err := protocol.HashOperationV1(result)
			if err != nil {
				t.Fatal(err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_package_operation_evidence WHERE device_id=$1 AND operation_id=$2 AND delivery_attempt_id=$3 AND command_kind='homebrew-install' AND package_kind='formula' AND package_identity='homebrew/core/sl' AND result_digest=$4 AND containment_report_digest=$5 AND pre_state_digest=$6 AND post_state_digest IS NULL AND accepted_at=(SELECT accepted_at FROM operation_result_receipts WHERE operation_id=$2 AND endpoint_id=$1)`, device, offer.OperationID, offer.DeliveryAttemptID, resultDigest[:], report, pre).Scan(&count); err != nil || count != evidence {
				t.Fatalf("HTTP accepted execution evidence=%d want=%d err=%v", count, evidence, err)
			}
			var total, decisions int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_package_operation_evidence),(SELECT count(*) FROM homebrew_package_source_decisions)`).Scan(&total, &decisions); err != nil || total != evidence || decisions != 0 {
				t.Fatalf("operation acceptance evidence=%d want=%d decisions=%d err=%v", total, evidence, decisions, err)
			}
		})
	}
}
