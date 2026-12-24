package endpointlogstream

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

type testCustody struct{}

func (testCustody) Resolve(context.Context, []byte) (Custody, error) {
	return Custody{InstanceID: "00000000-0000-0000-0000-000000000002", DeviceID: "device", PublicKey: make([]byte, 65)}, nil
}

type testCustodyFailure struct{ err error }

func (f testCustodyFailure) Resolve(context.Context, []byte) (Custody, error) {
	return Custody{}, f.err
}

type testVerifier struct {
	calls int
	err   error
}

func (v *testVerifier) Verify(context.Context, []byte, []byte, []byte) error { v.calls++; return v.err }

type testRepo struct {
	calls            int
	got              Custody
	commitReceipt    *Receipt
	commitErr        error
	configuration    Configuration
	configurationErr error
}

func (r *testRepo) Commit(_ context.Context, c Custody, _ Batch, x Receipt) (Receipt, bool, error) {
	r.calls++
	r.got = c
	if r.commitErr != nil {
		return Receipt{}, false, r.commitErr
	}
	if r.commitReceipt != nil {
		return *r.commitReceipt, false, nil
	}
	return x, false, nil
}
func (*testRepo) Query(context.Context, auth.Session, Query) (QueryResult, error) {
	return QueryResult{}, nil
}
func (r *testRepo) Configuration(context.Context, string) (Configuration, error) {
	return r.configuration, r.configurationErr
}
func (r *testRepo) OwnerConfiguration(context.Context, auth.Session, string) (Configuration, error) {
	return r.configuration, r.configurationErr
}
func (*testRepo) SetConfiguration(context.Context, auth.Session, Configuration, Audit) error {
	return nil
}
func (*testRepo) SetConfigurationResult(_ context.Context, _ auth.Session, configuration Configuration, _ Audit) (Configuration, error) {
	return configuration, nil
}
func validBatch(t *testing.T) []byte {
	t.Helper()
	attributes := []contract.AttributeV1{{Key: "service.name", Value: contract.AttributeValueV1{StringValue: "brewmdm.endpoint"}}, {Key: "service.namespace", Value: contract.AttributeValueV1{StringValue: "uk.brewmdm"}}, {Key: "telemetry.sdk.name", Value: contract.AttributeValueV1{StringValue: "brewmdm"}}, {Key: "telemetry.sdk.language", Value: contract.AttributeValueV1{StringValue: "swift"}}}
	record := contract.RecordV1{TimeUnixNano: "1", SeverityNumber: 9, SeverityText: "INFO", Attributes: []contract.AttributeV1{{Key: "brewmdm.component", Value: contract.AttributeValueV1{StringValue: "daemon"}}, {Key: "brewmdm.event", Value: contract.AttributeValueV1{StringValue: "daemon-started"}}}}
	rs := []contract.ResourceLogsV1{{Resource: contract.ResourceV1{Attributes: attributes}, ScopeLogs: []contract.ScopeLogsV1{{LogRecords: []contract.RecordV1{record}}}}}
	p := sha256.Sum256(canonicalPayload(rs))
	l := sha256.Sum256(canonicalLoss(nil))
	e := contract.BatchEnvelopeV1{SchemaID: contract.BatchSchemaIDV1, ProtocolVersion: 1, BatchID: "00000000-0000-0000-0000-000000000001", FirstSequence: "1", LastSequence: "1", RecordCount: "1", ResourceLogs: rs, LossLedgerSHA256: base64.RawURLEncoding.EncodeToString(l[:]), UncompressedPayloadSHA256: base64.RawURLEncoding.EncodeToString(p[:]), Signature: contract.BatchSignatureV1{Purpose: "endpoint-log-batch-v1", Domain: "brewmdm endpoint-log-batch v1", Algorithm: "p256-sha256-p1363", Value: base64.RawURLEncoding.EncodeToString(make([]byte, 64))}}
	raw, e2 := json.Marshal(e)
	if e2 != nil {
		t.Fatal(e2)
	}
	return raw
}
func TestAcceptChecksClosedPayloadDigestsAndCustodyBeforeCommit(t *testing.T) {
	raw := validBatch(t)
	v := &testVerifier{}
	r := &testRepo{}
	s := New(testCustody{}, v, r)
	s.now = func() time.Time { return time.Unix(1, 0) }
	if _, _, e := s.Accept(context.Background(), []byte("token"), raw); e != nil || v.calls != 1 || r.calls != 1 || r.got.DeviceID != "device" || r.got.InstanceID != "00000000-0000-0000-0000-000000000002" {
		t.Fatalf("accept result err=%v verifier=%d commits=%d custody=%+v", e, v.calls, r.calls, r.got)
	}
	var x map[string]any
	if json.Unmarshal(raw, &x) != nil {
		t.Fatal("decode")
	}
	x["body"] = "forbidden"
	bad, _ := json.Marshal(x)
	if _, _, e := s.Accept(context.Background(), []byte("token"), bad); !errors.Is(e, ErrInvalid) || r.calls != 1 {
		t.Fatalf("body err=%v commits=%d", e, r.calls)
	}
}
func TestAcceptRefusesSignatureBeforeCommit(t *testing.T) {
	v := &testVerifier{err: errors.New("bad")}
	r := &testRepo{}
	if _, _, e := New(testCustody{}, v, r).Accept(context.Background(), nil, validBatch(t)); !errors.Is(e, ErrRefused) || r.calls != 0 {
		t.Fatalf("err=%v commits=%d", e, r.calls)
	}
}

func TestAcceptPreservesTransientCustodyFailure(t *testing.T) {
	verifier := &testVerifier{}
	repository := &testRepo{}
	_, _, err := New(testCustodyFailure{err: ErrUnavailable}, verifier, repository).Accept(context.Background(), nil, validBatch(t))
	if !errors.Is(err, ErrUnavailable) || verifier.calls != 0 || repository.calls != 0 {
		t.Fatalf("Accept() error=%v verifier=%d commits=%d", err, verifier.calls, repository.calls)
	}
}

func TestAcceptPreservesAuthorityLossBeforePayloadVerificationOrCommit(t *testing.T) {
	verifier := &testVerifier{}
	repository := &testRepo{}
	_, _, err := New(testCustodyFailure{err: ErrAuthority}, verifier, repository).Accept(context.Background(), nil, validBatch(t))
	if !errors.Is(err, ErrAuthority) || verifier.calls != 0 || repository.calls != 0 {
		t.Fatalf("Accept() error=%v verifier=%d commits=%d", err, verifier.calls, repository.calls)
	}
}

func TestAcceptRefusesPayloadAndLossDigestMismatchBeforeCommit(t *testing.T) {
	for _, field := range []string{"payload digest", "loss digest"} {
		t.Run(field, func(t *testing.T) {
			var envelope contract.BatchEnvelopeV1
			if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
				t.Fatal(err)
			}
			if field == "payload digest" {
				envelope.UncompressedPayloadSHA256 = digest64([]byte("wrong payload"))
			} else {
				envelope.LossLedgerSHA256 = digest64([]byte("wrong loss ledger"))
			}
			raw, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			repository := &testRepo{}
			if _, _, err := New(testCustody{}, &testVerifier{}, repository).Accept(context.Background(), nil, raw); !errors.Is(err, ErrRefused) {
				t.Fatalf("Accept() error = %v, want %v", err, ErrRefused)
			}
			if repository.calls != 0 {
				t.Fatalf("digest failure committed %d times", repository.calls)
			}
		})
	}
}

func TestAcceptRefusesIngressBytesAndInvalidUTF8BeforeCommit(t *testing.T) {
	repository := &testRepo{}
	service := New(testCustody{}, &testVerifier{}, repository)
	tooLarge := make([]byte, int(contract.EndpointLogStreamV1OuterIngressBytes)+1)
	if _, _, err := service.Accept(context.Background(), nil, tooLarge); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized Accept() error = %v, want %v", err, ErrInvalid)
	}
	invalidUTF8 := append(validBatch(t), 0xff)
	if _, _, err := service.Accept(context.Background(), nil, invalidUTF8); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid UTF-8 Accept() error = %v, want %v", err, ErrInvalid)
	}
	if repository.calls != 0 {
		t.Fatalf("ingress validation committed %d times", repository.calls)
	}
}

func TestAcceptRejectsIncompleteRepositoryReceiptAsUnavailable(t *testing.T) {
	repository := &testRepo{commitReceipt: &Receipt{BatchID: "00000000-0000-0000-0000-000000000001"}}
	if _, _, err := New(testCustody{}, &testVerifier{}, repository).Accept(context.Background(), nil, validBatch(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("incomplete receipt Accept() error = %v, want %v", err, ErrUnavailable)
	}
	if repository.calls != 1 {
		t.Fatalf("incomplete receipt commit calls = %d, want 1", repository.calls)
	}
}

func TestResolveGeneratesDisabledConfigurationForMissingStateAndFailsClosedForCorruptionOrUnavailableStorage(t *testing.T) {
	now := time.Date(2026, time.August, 17, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name             string
		configuration    Configuration
		configurationErr error
		wantErr          error
		wantDisabled     bool
	}{
		{name: "missing configuration", configurationErr: ErrInvalid, wantDisabled: true},
		{name: "corrupt configuration", configuration: Configuration{DeviceID: "other", State: "enabled", RetentionClass: "diagnostic", IssuedAt: now, ExpiresAt: now.Add(time.Hour)}, wantErr: ErrUnavailable},
		{name: "unavailable storage", configurationErr: ErrUnavailable, wantErr: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := &testRepo{configuration: test.configuration, configurationErr: test.configurationErr}
			service := New(nil, nil, repository)
			service.now = func() time.Time { return now }
			configuration, err := service.Resolve(context.Background(), "device")
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("Resolve() error = %v, want %v", err, test.wantErr)
				}
				return
			}
			if err != nil || !test.wantDisabled {
				t.Fatalf("Resolve() configuration=%+v error=%v", configuration, err)
			}
			if configuration.DeviceID != "device" || configuration.State != "disabled" || configuration.RetentionClass != "diagnostic" || !configuration.IssuedAt.Equal(now) || !configuration.ExpiresAt.Equal(now.Add(time.Duration(contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds)*time.Second)) {
				t.Fatalf("generated disabled configuration = %+v", configuration)
			}
		})
	}
}

func TestDecodeBatchRequiresCanonicalSignedEnvelopeShapes(t *testing.T) {
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.FirstSequence = "01"
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("noncanonical sequence error=%v", err)
	}

	envelope.FirstSequence, envelope.LastSequence, envelope.RecordCount = "1", "2", "2"
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("record count mismatch error=%v", err)
	}

	envelope.LastSequence, envelope.RecordCount = "1", "1"
	envelope.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Attributes = append(envelope.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Attributes, contract.AttributeV1{Key: "brewmdm.stage", Value: contract.AttributeValueV1{StringValue: "admission"}}, contract.AttributeV1{Key: "brewmdm.stage", Value: contract.AttributeValueV1{StringValue: "admission"}})
	envelope.UncompressedPayloadSHA256 = digest64(canonicalPayload(envelope.ResourceLogs))
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate attribute error=%v", err)
	}
}

func TestDecodeBatchRejectsDuplicateMembersAndUnknownTypedFields(t *testing.T) {
	valid := validBatch(t)
	duplicate := append(append([]byte(nil), valid[:len(valid)-1]...), []byte(`,"schemaId":"urn:brewmdm:protocol:endpoint-log-stream-batch:v1"}`)...)
	if _, err := DecodeBatch(duplicate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate member error = %v, want %v", err, ErrInvalid)
	}
	unknown := append(append([]byte(nil), valid[:len(valid)-1]...), []byte(`,"unknown":true}`)...)
	if _, err := DecodeBatch(unknown); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown typed field error = %v, want %v", err, ErrInvalid)
	}
}

func TestDecodeBatchStructuralPreflightHonoursGeneratedBoundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{name: "depth at limit", raw: nestedJSON(int(contract.EndpointLogStreamV1NestingDepth)), want: true},
		{name: "depth over limit", raw: nestedJSON(int(contract.EndpointLogStreamV1NestingDepth) + 1), want: false},
		{name: "nodes at limit", raw: wideJSON(int(contract.EndpointLogStreamV1AggregateJsonNodes)), want: true},
		{name: "nodes over limit", raw: wideJSON(int(contract.EndpointLogStreamV1AggregateJsonNodes) + 1), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validEndpointLogJSONStructure(test.raw); got != test.want {
				t.Fatalf("validEndpointLogJSONStructure() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDecodeBatchRefusesAThousandRecordsWhenTheGeneratedNodeBoundIsExceeded(t *testing.T) {
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatal(err)
	}
	first := envelope.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	records := make([]contract.RecordV1, contract.EndpointLogStreamV1BatchRecords)
	for i := range records {
		records[i] = first
		records[i].TimeUnixNano = fmt.Sprintf("%d", i+1)
	}
	envelope.FirstSequence = "1"
	envelope.LastSequence = fmt.Sprint(contract.EndpointLogStreamV1BatchRecords)
	envelope.RecordCount = fmt.Sprint(contract.EndpointLogStreamV1BatchRecords)
	envelope.ResourceLogs[0].ScopeLogs[0].LogRecords = records
	digest := sha256.Sum256(canonicalPayload(envelope.ResourceLogs))
	envelope.UncompressedPayloadSHA256 = base64.RawURLEncoding.EncodeToString(digest[:])
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("DecodeBatch() error = %v, want %v", err, ErrInvalid)
	}
}

func TestDecodeBatchRejectsNoncanonicalBase64URLAliases(t *testing.T) {
	for _, field := range []string{"uncompressedPayloadSha256", "lossLedgerSha256", "signature"} {
		t.Run(field, func(t *testing.T) {
			var envelope map[string]any
			if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
				t.Fatal(err)
			}
			if field == "signature" {
				signature := envelope["signature"].(map[string]any)
				signature["value"] = noncanonicalBase64URLAlias(signature["value"].(string))
			} else {
				envelope[field] = noncanonicalBase64URLAlias(envelope[field].(string))
			}
			raw, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
				t.Fatalf("DecodeBatch() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestDecodeBatchEnforcesNamespaceAndHTTPCauseVocabulary(t *testing.T) {
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.ResourceLogs[0].Resource.Attributes[1].Value.StringValue = "arbitrary"
	envelope.UncompressedPayloadSHA256 = digest64(canonicalPayload(envelope.ResourceLogs))
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("free-text namespace error = %v, want %v", err, ErrInvalid)
	}

	envelope.ResourceLogs[0].Resource.Attributes[1].Value.StringValue = "uk.brewmdm"
	record := &envelope.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	record.SeverityNumber, record.SeverityText = 17, "ERROR"
	record.Attributes[1].Value.StringValue = "catalogue-request-failed"
	record.Attributes = append(record.Attributes, contract.AttributeV1{Key: "brewmdm.cause", Value: contract.AttributeValueV1{StringValue: "http-503"}})
	envelope.UncompressedPayloadSHA256 = digest64(canonicalPayload(envelope.ResourceLogs))
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); err != nil {
		t.Fatalf("documented HTTP cause rejected: %v", err)
	}

	record.Attributes[2].Value.StringValue = "http-600"
	envelope.UncompressedPayloadSHA256 = digest64(canonicalPayload(envelope.ResourceLogs))
	raw, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBatch(raw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("out-of-range HTTP cause error = %v, want %v", err, ErrInvalid)
	}
}

func noncanonicalBase64URLAlias(value string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := len(value) - 1
	index := strings.IndexByte(alphabet, value[last])
	return value[:last] + string(alphabet[index+1])
}

func TestCanonicalPayloadAndLossDigestsMatchSortedKeyRepresentation(t *testing.T) {
	var envelope contract.BatchEnvelopeV1
	if err := json.Unmarshal(validBatch(t), &envelope); err != nil {
		t.Fatal(err)
	}
	if got := digest64(canonicalPayload(envelope.ResourceLogs)); got != "XAfUcQltdv6RnVKYYjegqKkRjvdc8FS5xrT6QwK0BCY" {
		t.Fatalf("payload digest=%s", got)
	}
	if got := digest64(canonicalLoss(envelope.LossIntervals)); got != "T1PNoYwrqgwDVLtfmj7L5e0Sq02OEbqHPC8RFhICuUU" {
		t.Fatalf("loss digest=%s", got)
	}
}
func digest64(raw []byte) string {
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func nestedJSON(depth int) []byte {
	value := "null"
	for i := 0; i < depth; i++ {
		value = "[" + value + "]"
	}
	return []byte(value)
}

func wideJSON(nodes int) []byte {
	values := make([]string, nodes-1)
	for i := range values {
		values[i] = "null"
	}
	return []byte("[" + strings.Join(values, ",") + "]")
}
