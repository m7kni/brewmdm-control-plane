package auditexport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMaterializeBoundsRedactsAndDisclosesEvidenceMetadata(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	secret := "SYNTHETIC-SECRET-MARKER"
	events := []Event{
		{ID: "one", EventType: "first", OccurredAt: now, Data: json.RawMessage(`{"safe":"visible","nested":{"access_token":"` + secret + `"}}`)},
		{ID: "two", EventType: "second", OccurredAt: now.Add(time.Second), Data: json.RawMessage(`{"password":"` + secret + `"}`)},
	}
	artifact, _, err := materialize(events[:1], Scope{EventTypes: []string{"first", "second"}}, JSON, 1, true, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body := string(artifact.Content)
	for _, required := range []string{`"maximumRows":1`, `"rowCount":1`, `"truncated":true`, `"evidenceDigest":"`, `"eventTypes":["first","second"]`, `"access_token":"[redacted]"`, `"safe":"visible"`} {
		if !strings.Contains(body, required) {
			t.Fatalf("artifact omits %q: %s", required, body)
		}
	}
	if strings.Contains(body, secret) {
		t.Fatalf("artifact disclosed sensitive value: %s", body)
	}
}

func TestMaterializePreservesCanonicalEvidenceAcrossFormats(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 123000, time.UTC)
	const placeholder = "0000000000000000000000000000000000000000000000000000000000000000"
	const lookalike = `,"evidenceDigest":"` + placeholder + `"`
	events := []Event{{
		ID: "one", EventType: "user.authenticated", OccurredAt: now.In(time.FixedZone("fixture", 3600)),
		Data: json.RawMessage(`{"safe":"<text> & \u2028","evidenceDigest":"` + placeholder + `","access_token":"synthetic marker","path":{"PayloadType":"com.apple.security.pkcs12","PayloadContent":"synthetic marker"},"inline":{"PayloadType":"com.apple.declarations","Declarations":[{"password":"synthetic marker"}]}}`),
	}}
	const scopeJSON = `{"search":",\"evidenceDigest\":\"` + placeholder + `\""}`
	const redactedJSON = `{"access_token":"[redacted]","evidenceDigest":"` + placeholder + `","inline":{"Declarations":[{"password":"[redacted]"}],"PayloadType":"com.apple.declarations"},"path":{"PayloadContent":"[redacted]","PayloadType":"com.apple.security.pkcs12"},"safe":"\u003ctext\u003e \u0026 \u2028"}`
	const createdAt = "2026-08-12T10:00:00.000123Z"
	const expiresAt = "2026-08-12T11:00:00.000123Z"
	const redaction = "Sensitive values are replaced with [redacted]."
	const prefix = `{"schemaVersion":1,"scope":` + scopeJSON + `,"maximumRows":10,"rowCount":1,"truncated":false,"redaction":"` + redaction + `"`
	const suffix = `,"createdAt":"` + createdAt + `","expiresAt":"` + expiresAt + `","rows":[{"id":"one","eventType":"user.authenticated","actorUserId":null,"actorDeviceId":null,"subjectId":null,"occurredAt":"` + createdAt + `","data":` + redactedJSON + `}]}`
	wantDigest := sha256.Sum256([]byte(prefix + suffix))
	digestText := hex.EncodeToString(wantDigest[:])
	quoteCSV := func(field string) string { return `"` + strings.ReplaceAll(field, `"`, `""`) + `"` }
	for _, tc := range []struct {
		format Format
		body   string
	}{
		{JSON, prefix + `,"evidenceDigest":"` + digestText + `"` + suffix},
		{CSV, "schemaVersion,1\nmaximumRows,10\nrowCount,1\ntruncated,false\nredaction," + redaction + "\nevidenceDigest," + digestText +
			"\ncreatedAt," + createdAt + "\nexpiresAt," + expiresAt + "\nscope," + quoteCSV(scopeJSON) +
			"\n\nid,eventType,actorUserId,actorDeviceId,subjectId,occurredAt,data\none,user.authenticated,null,null,null," + createdAt + "," + quoteCSV(redactedJSON) + "\n"},
	} {
		t.Run(string(tc.format), func(t *testing.T) {
			artifact, digest, err := materialize(events, Scope{Search: lookalike}, tc.format, 10, false, now, now.Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if digest != wantDigest || artifact.EvidenceDigest != digestText {
				t.Fatalf("evidence digest = %x / %s, want %s", digest, artifact.EvidenceDigest, digestText)
			}
			if !bytes.Equal(artifact.Content, []byte(tc.body)) {
				t.Fatalf("canonical %s bytes differ from version 1 contract", tc.format)
			}
			if !verifyArtifactEvidence(artifact, wantDigest[:]) {
				t.Fatal("canonical artifact rejected by the download verifier")
			}
		})
	}
}

func TestArtifactEvidenceVerificationRejectsSerializedContentDrift(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	events := []Event{{ID: "one", EventType: "event", OccurredAt: now, Data: json.RawMessage(`{"safe":true}`)}}
	for _, format := range []Format{JSON, CSV} {
		artifact, digest, err := materialize(events, Scope{EventTypes: []string{"event"}}, format, 10, false, now, now.Add(time.Hour))
		if err != nil || !verifyArtifactEvidence(artifact, digest[:]) {
			t.Fatalf("verify %s artifact = %v, %v", format, err, verifyArtifactEvidence(artifact, digest[:]))
		}
		artifact.Content = append(bytes.Clone(artifact.Content), ' ')
		if verifyArtifactEvidence(artifact, digest[:]) {
			t.Fatalf("verifyArtifactEvidence accepted modified %s content", format)
		}
	}
}

func TestCSVArtifactDisclosesScopeBoundRetentionDigestAndNulls(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	artifact, _, err := materialize([]Event{{ID: "one", EventType: "event", OccurredAt: now, Data: json.RawMessage(`{"value":null}`)}}, Scope{}, CSV, 10, false, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body := string(artifact.Content)
	for _, required := range []string{"maximumRows,10", "truncated,false", "evidenceDigest,", "expiresAt,", `scope,{}`, ",null,null,null,"} {
		if !strings.Contains(body, required) {
			t.Fatalf("CSV omits %q: %s", required, body)
		}
	}
}
