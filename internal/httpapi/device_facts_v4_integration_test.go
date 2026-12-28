package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

//go:embed testdata/device-facts-v4/*.json
var deviceFactsV4Fixtures embed.FS

// TestDeviceFactsV4MountedHTTP uses the real mounted agent and owner routes,
// existing session authorizers, and the canonical PostgreSQL schema. The input
// corpus is copied byte-for-byte from the protocol repository.
func TestDeviceFactsV4MountedHTTP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	f := newLifecycleFactsFixture(ctx, t, startLedgerSchemaHarness(t))
	macID, macToken := uuid.NewString(), bytes.Repeat([]byte{3}, 32)
	f.seedEndpoint(t, macID, "Fixture Mac", macToken, "macos", "/opt/homebrew")
	at := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	raw := stampDeviceFactsV4Fixture(t, readDeviceFactsV4Fixture(t, "device-facts-macos-v4.json"), at)

	report := func(t *testing.T, body, token []byte, status string, current bool) devicefacts.ReportResult {
		t.Helper()
		res := f.post(body, token)
		var receipt devicefacts.ReportResult
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &receipt) != nil || receipt.Status != status || receipt.BecameCurrent != current || receipt.ObservationID == "" {
			t.Fatalf("agent report: got HTTP %d %s, want %s (became current: %t)", res.Code, res.Body.String(), status, current)
		}
		return receipt
	}
	assertCurrent := func(t *testing.T, id string, receipt devicefacts.ReportResult, want []byte) {
		t.Helper()
		res := f.ownerRequest("/api/v1/devices/" + id + "/facts")
		var got struct {
			DeviceID      string          `json:"deviceId"`
			ObservationID string          `json:"observationId"`
			CollectedAt   time.Time       `json:"collectedAt"`
			AcceptedAt    time.Time       `json:"acceptedAt"`
			Facts         json.RawMessage `json:"facts"`
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &got) != nil || got.DeviceID != id || got.ObservationID != receipt.ObservationID || !got.CollectedAt.Equal(receipt.CollectedAt) || !got.AcceptedAt.Equal(receipt.AcceptedAt) {
			t.Fatalf("owner current facts: %d %s", res.Code, res.Body.String())
		}
		if !reflect.DeepEqual(factsV4Members(t, got.Facts), factsV4Members(t, want)) {
			t.Fatalf("owner current facts changed the document: %s", got.Facts)
		}
	}
	assertStored := func(t *testing.T, id string, receipt devicefacts.ReportResult, body []byte) {
		t.Helper()
		var digest, stored []byte
		if err := f.db.QueryRow(ctx, `SELECT content_digest,facts FROM device_fact_observations WHERE device_id=$1 AND id=$2`, id, receipt.ObservationID).Scan(&digest, &stored); err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(body)
		if !bytes.Equal(digest, want[:]) || !reflect.DeepEqual(factsV4Members(t, stored), factsV4Members(t, body)) {
			t.Fatalf("stored facts did not preserve the original digest and full JSONB document: %x %s", digest, stored)
		}
	}

	// The upstream pretty-printed vector is posted as bytes, not re-encoded.
	// On the repin alone this fails with HTTP 400: dispatch does not know v4.
	first := report(t, raw, macToken, "committed", true)
	if !first.CollectedAt.Equal(at) {
		t.Fatalf("collectedAt = %s, want %s", first.CollectedAt, at)
	}
	assertStored(t, macID, first, raw)
	assertCurrent(t, macID, first, raw)
	if replay := report(t, raw, macToken, "replayed", true); replay.ObservationID != first.ObservationID || !replay.AcceptedAt.Equal(first.AcceptedAt) {
		t.Fatalf("replay changed the receipt: %+v", replay)
	}

	refuse := func(t *testing.T, fixture lifecycleFactsFixture, body, token []byte, status int) {
		t.Helper()
		state := func() (int, string) {
			var count int
			var heads string
			if err := fixture.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_fact_observations),
				COALESCE((SELECT string_agg(observation_id::text, ',' ORDER BY device_id) FROM device_fact_heads),'')`).Scan(&count, &heads); err != nil {
				t.Fatal(err)
			}
			return count, heads
		}
		count, heads := state()
		res := fixture.post(body, token)
		after, afterHeads := state()
		if res.Code != status || strings.Contains(res.Body.String(), "observationId") || count != after || heads != afterHeads {
			t.Fatalf("want HTTP %d and no mutation, got %d %s (counts: %d -> %d, heads: %s -> %s)", status, res.Code, res.Body.String(), count, after, heads, afterHeads)
		}
	}

	var corpus struct {
		Cases []struct {
			ID      string `json:"id"`
			Accept  bool   `json:"accept"`
			Changes []struct {
				Path   []string        `json:"path"`
				Value  json.RawMessage `json:"value"`
				Remove bool            `json:"remove"`
			} `json:"changes"`
		} `json:"cases"`
		RawCases []struct {
			ID      string `json:"id"`
			Find    string `json:"find"`
			Replace string `json:"replace"`
		} `json:"rawCases"`
	}
	if err := json.Unmarshal(readDeviceFactsV4Fixture(t, "device-facts-v4-cases.json"), &corpus); err != nil || len(corpus.Cases) != 38 || len(corpus.RawCases) != 5 {
		t.Fatalf("incomplete protocol v4 fixture corpus: %d typed, %d raw: %v", len(corpus.Cases), len(corpus.RawCases), err)
	}
	head, headBody := first, raw
	for i, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			body := factsV4Members(t, raw)
			body["collectedAt"] = at.Add(time.Duration(i+1) * time.Second).Format(time.RFC3339)
			for _, change := range c.Changes {
				target := body
				for _, key := range change.Path[:len(change.Path)-1] {
					target = target[key].(map[string]any)
				}
				key := change.Path[len(change.Path)-1]
				if change.Remove {
					if _, ok := target[key]; !ok {
						t.Fatalf("fixture removal did not find %v", change.Path)
					}
					delete(target, key)
				} else {
					target[key] = change.Value
				}
			}
			candidate, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if !c.Accept {
				refuse(t, f, candidate, macToken, http.StatusBadRequest)
				return
			}
			accepted := report(t, candidate, macToken, "committed", true)
			assertStored(t, macID, accepted, candidate)
			assertCurrent(t, macID, accepted, candidate)
			head, headBody = accepted, candidate
		})
	}
	// Use a free timestamp so an implementation that normalises malformed raw
	// input would commit (rather than accidentally hit a timestamp conflict).
	rawProbe := stampDeviceFactsV4Fixture(t, raw, at.Add(-time.Second))
	for _, c := range corpus.RawCases {
		t.Run(c.ID, func(t *testing.T) {
			refuse(t, f, replaceFactsV4Bytes(t, rawProbe, c.Find, c.Replace), macToken, http.StatusBadRequest)
		})
	}
	t.Run("malformed and bounds", func(t *testing.T) {
		refuse(t, f, append([]byte{0xef, 0xbb, 0xbf}, rawProbe...), macToken, http.StatusBadRequest)
		refuse(t, f, append(bytes.Clone(rawProbe), []byte("{}")...), macToken, http.StatusBadRequest)
		refuse(t, f, replaceFactsV4Bytes(t, rawProbe, "VirtualMac2,1", "\xff"), macToken, http.StatusBadRequest)
		bound := int(protocol.DeviceFactsV4CommandLineToolsVersionUtf8Bytes)
		refuse(t, f, replaceFactsV4Bytes(t, rawProbe, "27.0.0.0.1.1000000000", strings.Repeat("9", bound+1)), macToken, http.StatusBadRequest)
		boundary := replaceFactsV4Bytes(t, rawProbe, "27.0.0.0.1.1000000000", strings.Repeat("9", bound))
		boundary = append(boundary, bytes.Repeat([]byte{' '}, int(protocol.DeviceFactsV1OuterIngressBytes)-len(boundary))...)
		refuse(t, f, append(bytes.Clone(boundary), ' '), macToken, http.StatusRequestEntityTooLarge)
		older := report(t, boundary, macToken, "committed", false)
		assertStored(t, macID, older, boundary)
		assertCurrent(t, macID, head, headBody)
		future := stampDeviceFactsV4Fixture(t, rawProbe, at.Add(24*time.Hour))
		refuse(t, f, future, macToken, http.StatusBadRequest)
	})

	t.Run("authority", func(t *testing.T) {
		refuse(t, f, raw, bytes.Repeat([]byte{99}, 32), http.StatusUnauthorized)
		refuse(t, f, raw, nil, http.StatusUnauthorized)
		linuxID, linuxToken := uuid.NewString(), bytes.Repeat([]byte{4}, 32)
		f.seedEndpoint(t, linuxID, "Fixture Linux", linuxToken, "linux", "/home/linuxbrew/.linuxbrew")
		refuse(t, f, raw, linuxToken, http.StatusUnauthorized)
		linux := stampDeviceFactsV4Fixture(t, readDeviceFactsV4Fixture(t, "device-facts-linux-v3.json"), at)
		refuse(t, f, linux, macToken, http.StatusUnauthorized)
		refuse(t, f, replaceFactsV4Bytes(t, linux, "brewmdm.device-facts/v3", "brewmdm.device-facts/v4"), linuxToken, http.StatusBadRequest)
		// A Linux device's own Linux reading is stored and served.
		accepted := report(t, linux, linuxToken, "committed", true)
		assertStored(t, linuxID, accepted, linux)
		assertCurrent(t, linuxID, accepted, linux)

		foreignID, foreignToken := uuid.NewString(), bytes.Repeat([]byte{5}, 32)
		f.seedEndpoint(t, foreignID, "Other Fixture Mac", foreignToken, "macos", "/opt/homebrew")
		claim := replaceFactsV4Bytes(t, raw, "{\n", "{\n\"deviceId\":\""+foreignID+"\",")
		refuse(t, f, claim, macToken, http.StatusBadRequest)
		foreign := report(t, raw, foreignToken, "committed", true)
		if foreign.ObservationID == first.ObservationID {
			t.Fatal("same bytes in another authenticated device disclosed a foreign replay")
		}
		assertCurrent(t, foreignID, foreign, raw)

		// The agent-only refusal runs against the actual endpoint predecessor.
		h := testdb.StartWithSchema(t, fingerprinttest.EndpointPlatformBindingPredecessor(t))
		ownerID := uuid.NewString()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, ownerID); err != nil {
			t.Fatal(err)
		}
		legacy := lifecycleFactsForOwner(ctx, t, h, ownerID)
		legacyID, legacyToken := uuid.NewString(), bytes.Repeat([]byte{6}, 32)
		legacy.seedEndpoint(t, legacyID, "Unclassified Fixture", legacyToken, nil, nil)
		refuse(t, legacy, raw, legacyToken, http.StatusUnauthorized)
		refuse(t, legacy, ubuntuFacts(t, at, map[string]any{"state": "unavailable"}), legacyToken, http.StatusUnauthorized)
	})

	t.Run("Ubuntu v5 reports and legacy Linux heads", func(t *testing.T) {
		id, token := uuid.NewString(), bytes.Repeat([]byte{7}, 32)
		f.seedEndpoint(t, id, "Fixture Ubuntu", token, "linux", "/home/linuxbrew/.linuxbrew")
		legacy := ubuntuFacts(t, at.Add(-time.Second), nil)
		assertCurrent(t, id, report(t, legacy, token, "committed", true), legacy)

		// Make the stored document itself larger than the previous ingress
		// limit, including a foreign architecture for the same package.
		rows := make([]map[string]string, protocol.DeviceFactsV5MaximumUpdates)
		for i := range rows {
			rows[i] = map[string]string{
				"name":         fmt.Sprintf("fixture-%04d", i/2),
				"architecture": []string{"arm64", "amd64"}[i%2],
				"installed":    "2:1.0-1",
				"candidate":    "2:1.0-1ubuntu0.1",
				"eligibility":  []string{"eligible", "held", "blocked"}[i%3],
			}
		}
		complete := map[string]any{
			"state":          "complete",
			"updates":        rows,
			"observedAt":     at.Add(-time.Minute).Format(time.RFC3339),
			"indexExpiresAt": at.Add(time.Hour).Format(time.RFC3339),
		}
		body := ubuntuFacts(t, at, complete)
		padded := append(bytes.Clone(body), bytes.Repeat([]byte{' '}, int(protocol.DeviceFactsV5OuterIngressBytes)-len(body))...)
		refuse(t, f, append(bytes.Clone(padded), ' '), token, http.StatusRequestEntityTooLarge)
		refuse(t, f, body, macToken, http.StatusUnauthorized)
		refuse(t, f, body, nil, http.StatusUnauthorized)
		refuse(t, f, replaceFactsV4Bytes(t, body, `"state":"complete"`, `"state":"stale","state":"complete"`), token, http.StatusBadRequest)
		refuse(t, f, replaceFactsV4Bytes(t, body, `"24.04"`, `"22.04"`), token, http.StatusBadRequest)
		refuse(t, f, replaceFactsV4Bytes(t, body, at.Add(time.Hour).Format(time.RFC3339), at.Format(time.RFC3339)), token, http.StatusBadRequest)
		refuse(t, f, ubuntuFacts(t, at.Add(24*time.Hour), map[string]any{"state": "unavailable"}), token, http.StatusBadRequest)

		first := report(t, padded, token, "committed", true)
		assertStored(t, id, first, padded)
		assertCurrent(t, id, first, body)
		replay := report(t, padded, token, "replayed", true)
		if replay.ObservationID != first.ObservationID || !replay.AcceptedAt.Equal(first.AcceptedAt) {
			t.Fatalf("v5 replay changed the receipt: %+v", replay)
		}
		refuse(t, f, body, token, http.StatusConflict)
		older := ubuntuFacts(t, at.Add(-2*time.Second), map[string]any{"state": "stale"})
		report(t, older, token, "committed", false)
		assertCurrent(t, id, first, body)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+id+"/facts", nil).WithContext(ctx)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized || strings.Contains(res.Body.String(), "ubuntuSecurityUpdates") {
			t.Fatalf("unauthenticated owner read: %d %s", res.Code, res.Body)
		}

		complete["updates"] = []any{}
		for i, assessment := range []any{complete, map[string]any{"state": "stale"}, map[string]any{"state": "unavailable"}} {
			next := ubuntuFacts(t, at.Add(time.Duration(i+1)*time.Second), assessment)
			head := report(t, next, token, "committed", true)
			assertCurrent(t, id, head, next)
		}
		// A newer v3 report has no assessment. Replaying the older complete
		// v5 report must never restore its package list.
		next := ubuntuFacts(t, at.Add(4*time.Second), nil)
		head := report(t, next, token, "committed", true)
		historic := report(t, padded, token, "replayed", false)
		if historic.ObservationID != first.ObservationID {
			t.Fatalf("v5 replay replaced its original observation: %+v", historic)
		}
		assertCurrent(t, id, head, next)
	})

	t.Run("newer legacy head replaces v4", func(t *testing.T) {
		refuse(t, f, bytes.TrimSpace(raw), macToken, http.StatusConflict)
		for i, name := range []string{"device-facts-v1.json", "device-facts-prefix-observations-v2.json", "device-facts-macos-v3.json"} {
			// Each revision independently supersedes a v4 head, not another legacy head.
			v4 := stampDeviceFactsV4Fixture(t, raw, at.Add(time.Duration(40+2*i)*time.Second))
			previous := report(t, v4, macToken, "committed", true)
			assertCurrent(t, macID, previous, v4)
			legacy := stampDeviceFactsV4Fixture(t, readDeviceFactsV4Fixture(t, name), previous.CollectedAt.Add(time.Second))
			next := report(t, legacy, macToken, "committed", true)
			assertCurrent(t, macID, next, legacy) // Exact member comparison also proves CLT is absent.
			assertStored(t, macID, previous, v4)
			replay := report(t, v4, macToken, "replayed", false)
			if replay.ObservationID != previous.ObservationID || !replay.AcceptedAt.Equal(previous.AcceptedAt) {
				t.Fatalf("historic replay changed its receipt: %+v", replay)
			}
			assertCurrent(t, macID, next, legacy)
		}
	})
}

// An absent assessment is exactly the Linux v3 wire contract.
func ubuntuFacts(t *testing.T, at time.Time, assessment any) []byte {
	t.Helper()
	fields := factsV4Members(t, readDeviceFactsV4Fixture(t, "device-facts-linux-v3.json"))
	fields["operatingSystem"] = map[string]any{"name": "Linux", "distributionId": "ubuntu", "version": "24.04", "kernelRelease": "6.8.0-generic"}
	fields["runtime"].(map[string]any)["lastBootAt"] = nil
	fields["collectedAt"] = at.Format(time.RFC3339)
	if assessment != nil {
		fields["hashRevision"] = "brewmdm.device-facts/v5"
		fields["ubuntuSecurityUpdates"] = assessment
	}
	body, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func readDeviceFactsV4Fixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := deviceFactsV4Fixtures.ReadFile("testdata/device-facts-v4/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func factsV4Members(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		t.Fatalf("malformed fixture or readback object: %v", err)
	}
	return fields
}

func stampDeviceFactsV4Fixture(t *testing.T, body []byte, at time.Time) []byte {
	t.Helper()
	old, ok := factsV4Members(t, body)["collectedAt"].(string)
	if !ok {
		t.Fatal("fixture needs a timestamp")
	}
	return replaceFactsV4Bytes(t, body, old, at.Format(time.RFC3339))
}

func replaceFactsV4Bytes(t *testing.T, body []byte, old, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(body, []byte(old)) || old == replacement {
		t.Fatalf("fixture edit did not change the bytes: %q", old)
	}
	return bytes.Replace(body, []byte(old), []byte(replacement), 1)
}
