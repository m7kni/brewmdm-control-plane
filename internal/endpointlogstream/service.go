// Package endpointlogstream owns the closed, device-custodied log-stream boundary.
package endpointlogstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var (
	ErrInvalid = errors.New("endpoint log stream input is invalid")
	ErrRefused = errors.New("endpoint log stream refused")
	// ErrAuthority means device custody no longer authorizes the batch. HTTP
	// maps it to its fixed 401 response; it must never create a terminal refusal
	// receipt.
	ErrAuthority   = errors.New("endpoint log stream authority is unavailable")
	ErrConflict    = errors.New("endpoint log stream configuration conflicts")
	ErrUnavailable = errors.New("endpoint log stream unavailable")
)

var componentValues = set("daemon", "containment", "root-helper")
var namespaceValues = set("uk.brewmdm", "app.brewmdm")
var debugEventValues = set("enrollment-attempt", "session-retry-scheduled", "policy-reconciliation-attempt", "catalogue-query-succeeded", "root-helper-request-completed")
var infoEventValues = set("daemon-started", "enrollment-challenge-presented", "session-established", "policy-converged", "inventory-collection-triggered", "inventory-published", "operation-offer-websocket-received", "operation-offer-long-poll-received", "operation-offer-long-poll-fallback", "operation-started", "operation-terminal", "catalogue-request-succeeded", "self-install-request-succeeded", "containment-started", "containment-terminal", "root-helper-started", "device-identity-key-recovered", "endpoint-update-trust-lineage", "compiled-protocol-revision", "enrollment-identity-provider", "policy-trust-roots", "endpoint-update-assessor", "endpoint-update-target")
var errorEventValues = set("enrollment-refused", "policy-reconciliation-refused", "convergence-blocked", "inventory-collection-failed", "inventory-publication-failed", "dependency-edges-publication-failed", "custom-attribute-publication-failed", "catalogue-query-failed", "catalogue-request-failed", "self-install-request-failed", "root-helper-request-refused", "endpoint-update-poll-failed")
var eventValues = union(debugEventValues, infoEventValues, errorEventValues)
var stageValues = set("receipt-drain", "terminal-reconcile", "session", "resolve", "staging", "staged-read", "receipt-read", "admission", "download", "assessment", "stage-write", "acknowledgement", "rollback-authorization")
var causeValues = set("concurrent-run", "binding-conflict", "key-unavailable", "enrollment-failed", "enrollment-invalid-input", "enrollment-terminal", "enrollment-retryable-preapproval", "enrollment-retryable-completion", "enrollment-preapproval-outcome-unknown", "enrollment-concurrent-action", "session-unavailable", "session-transient", "session-persistent", "session-terminal", "unavailable", "cancelled", "policy-trust-unavailable", "policy-authority-changed", "state-unavailable", "response-rejected", "invalid-report", "request-too-large", "terminal", "invalid-catalogue-formula-identities", "inventory-command-failed", "formula-metadata-command-failed", "outdated-command-failed", "version-command-failed", "invalid-inventory-source", "invalid-version-output", "invalid-snapshot", "denied", "conflict", "rate-limited", "transport-failure", "invalid-response", "invalid-request", "invalid-origin", "response-too-large", "custody-unavailable", "signing-failed", "device-identity-acl-refused", "persistence", "manifest-rejected", "manifest-expired", "rollback-floor", "package-rejected", "assessment-rejected", "staged-package-conflict", "receipt-conflict", "rollback-source-absent", "invalid-manifest-identifier", "manifest-undecodable", "trust-root-unknown", "signature-mismatch", "package-identifier-mismatch", "developer-team-mismatch", "agent-version-out-of-range", "macos-version-out-of-range", "rollback-directive-mismatch", "unclassified")
var dispositionValues = set("succeeded", "failed", "cancelled", "expired", "denied", "completed", "prelaunch-failed", "post-start-failed", "report-pending", "result-pending", "target-denied", "predicted-member-denied", "executed-contained", "executed-with-admitted-divergence", "policy-unavailable-or-corrupt", "prediction-unavailable-or-ambiguous", "pre-state-changed", "execution-failed-contained", "containment-breach", "containment-unknown", "available", "state-unavailable", "required-cask-install-unavailable", "operation-failed-closed")

func set(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}
func union(sets ...map[string]bool) map[string]bool {
	result := map[string]bool{}
	for _, values := range sets {
		for value := range values {
			result[value] = true
		}
	}
	return result
}

type Custody struct {
	InstanceID, DeviceID string
	PublicKey            []byte
	SessionToken         []byte
}
type CustodyResolver interface {
	Resolve(context.Context, []byte) (Custody, error)
}
type Verifier interface {
	Verify(context.Context, []byte, []byte, []byte) error
}
type Repository interface {
	Commit(context.Context, Custody, Batch, Receipt) (Receipt, bool, error)
	Query(context.Context, auth.Session, Query) (QueryResult, error)
	Configuration(context.Context, string) (Configuration, error)
	OwnerConfiguration(context.Context, auth.Session, string) (Configuration, error)
	SetConfiguration(context.Context, auth.Session, Configuration, Audit) error
	SetConfigurationResult(context.Context, auth.Session, Configuration, Audit) (Configuration, error)
}
type Batch struct {
	Envelope                  contract.BatchEnvelopeV1
	Raw                       []byte
	PayloadDigest, LossDigest []byte
}
type Receipt struct {
	BatchID, FirstSequence, LastSequence, StreamReceiptID string
	ReceivedAt                                            time.Time
	Disposition                                           string
}
type Record struct {
	DeviceID    string    `json:"deviceId"`
	OccurredAt  time.Time `json:"occurredAt"`
	Component   string    `json:"component"`
	Event       string    `json:"event"`
	Stage       string    `json:"stage,omitempty"`
	Cause       string    `json:"cause,omitempty"`
	Disposition string    `json:"disposition,omitempty"`
}
type QueryResult struct {
	Records   []Record
	Truncated bool
}
type Query struct {
	DeviceID                                    string
	From, To                                    time.Time
	Component, Event, Stage, Cause, Disposition string
}
type Configuration struct {
	DeviceID, State, RetentionClass string
	IssuedAt, ExpiresAt             time.Time
	Revision                        int64
	ExpectedRevision                int64
	ExpiresInSeconds                uint64
}
type Audit struct {
	ActorID, Action string
	At              time.Time
}
type Service struct {
	custody    CustodyResolver
	verifier   Verifier
	repository Repository
	now        func() time.Time
}

func New(c CustodyResolver, v Verifier, r Repository) *Service {
	return &Service{custody: c, verifier: v, repository: r, now: time.Now}
}

func (s *Service) Accept(ctx context.Context, token, raw []byte) (Receipt, bool, error) {
	if s == nil || s.custody == nil || s.verifier == nil || s.repository == nil || len(raw) == 0 || uint64(len(raw)) > contract.EndpointLogStreamV1OuterIngressBytes {
		return Receipt{}, false, ErrInvalid
	}
	c, err := s.custody.Resolve(ctx, token)
	if errors.Is(err, ErrUnavailable) {
		return Receipt{}, false, ErrUnavailable
	}
	if errors.Is(err, ErrAuthority) {
		return Receipt{}, false, ErrAuthority
	}
	if err != nil || c.InstanceID == "" || c.DeviceID == "" || len(c.PublicKey) != contract.EndpointLogStreamV1P256PublicKeyBytes {
		return Receipt{}, false, ErrRefused
	}
	b, err := DecodeBatch(raw)
	if err != nil {
		return Receipt{}, false, err
	}
	if err = s.verifier.Verify(ctx, c.PublicKey, signedInput(b.Envelope), mustDecode(b.Envelope.Signature.Value)); err != nil {
		return Receipt{}, false, ErrRefused
	}
	want := sha256.Sum256(canonicalPayload(b.Envelope.ResourceLogs))
	if string(want[:]) != string(b.PayloadDigest) {
		return Receipt{}, false, ErrRefused
	}
	want = sha256.Sum256(canonicalLoss(b.Envelope.LossIntervals))
	if string(want[:]) != string(b.LossDigest) {
		return Receipt{}, false, ErrRefused
	}
	if b.requiresDiagnosticRetention() {
		configuration, err := s.Resolve(ctx, c.DeviceID)
		if err != nil {
			return Receipt{}, false, err
		}
		if configuration.State != string(contract.StreamStateV1Enabled) || configuration.RetentionClass != string(contract.RetentionClassV1Diagnostic) {
			return Receipt{}, false, ErrRefused
		}
	}
	r := Receipt{BatchID: b.Envelope.BatchID, FirstSequence: b.Envelope.FirstSequence, LastSequence: b.Envelope.LastSequence, ReceivedAt: s.now().UTC(), StreamReceiptID: b.Envelope.BatchID, Disposition: "accepted"}
	got, replayed, err := s.repository.Commit(ctx, c, b, r)
	if err != nil {
		return Receipt{}, false, err
	}
	if !complete(got, b.Envelope) {
		return Receipt{}, false, ErrUnavailable
	}
	return got, replayed, nil
}
func (s *Service) Query(ctx context.Context, session auth.Session, q Query) (QueryResult, error) {
	if s == nil || s.repository == nil || q.DeviceID == "" || !q.To.After(q.From) || q.To.Sub(q.From) > time.Duration(contract.EndpointLogStreamV1QueryMaximumWindowSeconds)*time.Second || !closed(q.Component, q.Event, q.Stage, q.Cause, q.Disposition) {
		return QueryResult{}, ErrInvalid
	}
	return s.repository.Query(ctx, session, q)
}
func (s *Service) Resolve(ctx context.Context, deviceID string) (Configuration, error) {
	if s == nil || s.repository == nil || deviceID == "" {
		return Configuration{}, ErrInvalid
	}
	c, err := s.repository.Configuration(ctx, deviceID)
	if errors.Is(err, ErrUnavailable) {
		return Configuration{}, ErrUnavailable
	}
	if err != nil {
		now := s.now().UTC()
		return Configuration{DeviceID: deviceID, State: string(contract.StreamStateV1Disabled), RetentionClass: string(contract.RetentionClassV1Diagnostic), IssuedAt: now, ExpiresAt: now.Add(time.Duration(contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds) * time.Second), Revision: 0}, nil
	}
	if !validPersistedConfiguration(c, deviceID) {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}

// OwnerConfiguration performs the same fail-closed projection as Resolve but
// requires the repository's fresh owner authorization before reading state.
// A missing row is intentionally projected as virtual disabled revision zero.
func (s *Service) OwnerConfiguration(ctx context.Context, session auth.Session, deviceID string) (Configuration, error) {
	if s == nil || s.repository == nil || deviceID == "" {
		return Configuration{}, ErrInvalid
	}
	c, err := s.repository.OwnerConfiguration(ctx, session, deviceID)
	if errors.Is(err, ErrInvalid) {
		return Configuration{DeviceID: deviceID, State: string(contract.StreamStateV1Disabled), RetentionClass: string(contract.RetentionClassV1Diagnostic), Revision: 0}, nil
	}
	if err != nil {
		return Configuration{}, err
	}
	if !validPersistedConfiguration(c, deviceID) {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}
func (s *Service) Configure(ctx context.Context, session auth.Session, c Configuration) error {
	_, err := s.configure(ctx, session, c)
	return err
}

// ConfigureResult is the owner mutation surface used by HTTP. It returns the
// row written by the same transaction, while Configure preserves the existing
// error-only service API used by agent/control-plane callers.
func (s *Service) ConfigureResult(ctx context.Context, session auth.Session, c Configuration) (Configuration, error) {
	return s.configure(ctx, session, c)
}

func (s *Service) configure(ctx context.Context, session auth.Session, c Configuration) (Configuration, error) {
	if s == nil || s.repository == nil || c.DeviceID == "" || session.UserID == "" || (c.State != "enabled" && c.State != "disabled") || c.RetentionClass != string(contract.RetentionClassV1Diagnostic) || c.ExpectedRevision < 0 || !validConfigurationLifetime(c) {
		return Configuration{}, ErrInvalid
	}
	audit := Audit{ActorID: session.UserID, Action: "endpoint-log-stream-configured"}
	return s.repository.SetConfigurationResult(ctx, session, c, audit)
}

func validConfigurationLifetime(c Configuration) bool {
	maximum := time.Duration(contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds) * time.Second
	if c.ExpiresInSeconds != 0 {
		return c.ExpiresInSeconds <= contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds
	}
	return c.ExpiresAt.After(c.IssuedAt) && c.ExpiresAt.Sub(c.IssuedAt) <= maximum
}

func validPersistedConfiguration(c Configuration, deviceID string) bool {
	return c.DeviceID == deviceID && c.Revision > 0 &&
		(c.State == string(contract.StreamStateV1Disabled) || c.State == string(contract.StreamStateV1Enabled)) &&
		(c.RetentionClass == string(contract.RetentionClassV1Diagnostic) || c.RetentionClass == string(contract.RetentionClassV1Audit)) &&
		c.ExpiresAt.After(c.IssuedAt) &&
		c.ExpiresAt.Sub(c.IssuedAt) <= time.Duration(contract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds)*time.Second
}

func DecodeBatch(raw []byte) (Batch, error) {
	if uint64(len(raw)) > contract.EndpointLogStreamV1OuterIngressBytes || !utf8.Valid(raw) || !validEndpointLogJSONStructure(raw) {
		return Batch{}, ErrInvalid
	}
	var e contract.BatchEnvelopeV1
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil || d.Decode(&struct{}{}) != io.EOF || e.SchemaID != contract.BatchSchemaIDV1 || e.ProtocolVersion != contract.EndpointLogStreamV1FormatVersion || !validEnvelope(e) {
		return Batch{}, ErrInvalid
	}
	p := mustDecode(e.UncompressedPayloadSHA256)
	l := mustDecode(e.LossLedgerSHA256)
	if len(p) != contract.EndpointLogStreamV1DigestBytes || len(l) != contract.EndpointLogStreamV1DigestBytes {
		return Batch{}, ErrInvalid
	}
	return Batch{Envelope: e, Raw: append([]byte(nil), raw...), PayloadDigest: p, LossDigest: l}, nil
}

// validEndpointLogJSONStructure walks the raw document before typed decoding.
// encoding/json otherwise keeps only the last duplicate object member, and its
// ordinary decoder does not impose the generated endpoint-log depth or node
// ceilings.
func validEndpointLogJSONStructure(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if err := walkEndpointLogJSONValue(decoder, 0, &nodes); err != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func walkEndpointLogJSONValue(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	(*nodes)++
	if *nodes > contract.EndpointLogStreamV1AggregateJsonNodes {
		return ErrInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	depth := parentDepth + 1
	if depth > contract.EndpointLogStreamV1NestingDepth {
		return ErrInvalid
	}
	switch delimiter {
	case '{':
		keys := map[string]struct{}{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return ErrInvalid
			}
			if _, exists := keys[name]; exists {
				return ErrInvalid
			}
			keys[name] = struct{}{}
			if err := walkEndpointLogJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkEndpointLogJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	default:
		return ErrInvalid
	}
}

func validEnvelope(e contract.BatchEnvelopeV1) bool {
	first, a := uint64v(e.FirstSequence)
	last, b := uint64v(e.LastSequence)
	count, c := uint64v(e.RecordCount)
	records, validRecords := validLogs(e.ResourceLogs)
	return a && b && c && canonicalUint64(e.FirstSequence, first) && canonicalUint64(e.LastSequence, last) && canonicalUint64(e.RecordCount, count) && first <= last && count == last-first+1 && e.RecordCount == strconv.Itoa(records) && count <= contract.EndpointLogStreamV1BatchRecords && len(e.ResourceLogs) == 1 && canonicalid.Valid(e.BatchID) && e.Signature.Purpose == "endpoint-log-batch-v1" && e.Signature.Domain == "brewmdm endpoint-log-batch v1" && e.Signature.Algorithm == "p256-sha256-p1363" && len(mustDecode(e.Signature.Value)) == contract.EndpointLogStreamV1P1363SignatureBytes && validRecords && validLoss(e.LossIntervals)
}
func validLogs(rs []contract.ResourceLogsV1) (int, bool) {
	n := 0
	for _, r := range rs {
		if len(r.Resource.Attributes) != 4 || !attrs(r.Resource.Attributes, []string{"service.name", "service.namespace", "telemetry.sdk.name", "telemetry.sdk.language"}, []string{"brewmdm.endpoint", "", "brewmdm", "swift"}) || !namespaceValues[r.Resource.Attributes[1].Value.StringValue] {
			return 0, false
		}
		if len(r.ScopeLogs) != 1 {
			return 0, false
		}
		for _, s := range r.ScopeLogs {
			if len(s.LogRecords) == 0 {
				return 0, false
			}
			for _, x := range s.LogRecords {
				n++
				if timestamp, ok := uint64v(x.TimeUnixNano); !ok || !canonicalUint64(x.TimeUnixNano, timestamp) || !validSeverity(x.SeverityNumber, x.SeverityText) || !validRecordAttributes(x) {
					return 0, false
				}
			}
		}
	}
	return n, n > 0 && uint64(n) <= contract.EndpointLogStreamV1BatchRecords
}
func attrs(a []contract.AttributeV1, keys, vals []string) bool {
	if len(a) != len(keys) {
		return false
	}
	for i := range a {
		if a[i].Key != keys[i] || (vals[i] != "" && a[i].Value.StringValue != vals[i]) {
			return false
		}
	}
	return true
}
func validRecordAttributes(record contract.RecordV1) bool {
	outcome, err := contract.ReadLocalCommandOutcomeV1(record)
	return err == nil && (outcome != nil || recordAttrs(record.SeverityNumber, record.Attributes))
}

func recordAttrs(severity uint64, a []contract.AttributeV1) bool {
	if len(a) < 2 || len(a) > 5 {
		return false
	}
	if len(a) >= 4 && a[3].Key == "brewmdm.cause" && resolveResponseCause(a[3].Value.StringValue) {
		return severity == 17 && attrs(a,
			[]string{"brewmdm.component", "brewmdm.event", "brewmdm.stage", "brewmdm.cause"},
			[]string{"daemon", "endpoint-update-poll-failed", "resolve", ""})
	}
	if !attrs(a[:2], []string{"brewmdm.component", "brewmdm.event"}, []string{"", ""}) {
		return false
	}
	lastOptional := 1
	for i, x := range a {
		if x.Value.StringValue == "" {
			return false
		}
		if i == 0 && !componentValues[x.Value.StringValue] || i == 1 && !eventForSeverity(severity, x.Value.StringValue) {
			return false
		}
		if i > 1 {
			position := optionalAttributePosition(x.Key, x.Value.StringValue)
			if position <= lastOptional {
				return false
			}
			lastOptional = position
		}
	}
	return true
}

// Resolve response causes are not in the shared V1 record vocabulary. They
// are valid only on the exact ingress tuple or as exact owner selectors.
func resolveResponseCause(value string) bool {
	return slices.Contains(ExactQueryCauses(), value)
}

func (b Batch) requiresDiagnosticRetention() bool {
	for _, resource := range b.Envelope.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			for _, record := range scope.LogRecords {
				for _, attribute := range record.Attributes {
					if attribute.Key == "brewmdm.cause" && resolveResponseCause(attribute.Value.StringValue) {
						return true
					}
				}
			}
		}
	}
	return false
}

func eventForSeverity(severity uint64, value string) bool {
	switch severity {
	case 5:
		return debugEventValues[value]
	case 9:
		return infoEventValues[value]
	case 17:
		return errorEventValues[value]
	default:
		return false
	}
}
func optionalAttributePosition(key, value string) int {
	switch key {
	case "brewmdm.stage":
		if stageValues[value] {
			return 2
		}
	case "brewmdm.cause":
		if validCause(value) {
			return 3
		}
	case "brewmdm.disposition":
		if dispositionValues[value] {
			return 4
		}
	}
	return 0
}
func validLoss(v []contract.LossIntervalV1) bool {
	if uint64(len(v)) > contract.EndpointLogStreamV1LossLedgerEntries {
		return false
	}
	for _, x := range v {
		a, ok := uint64v(x.FirstSequence)
		b, ok2 := uint64v(x.LastSequence)
		if !ok || !ok2 || !canonicalUint64(x.FirstSequence, a) || !canonicalUint64(x.LastSequence, b) || a > b || !map[string]bool{"debug": true, "info": true, "error": true}[x.Severity] || !map[string]bool{"buffer-pressure": true, "record-invalid": true, "record-oversize": true, "batch-oversize": true, "batch-expired": true, "authorization-expired": true, "signing-unavailable": true, "server-refused": true}[x.Reason] {
			return false
		}
	}
	return true
}
func closed(v ...string) bool {
	return (v[0] == "" || componentValues[v[0]]) &&
		(v[1] == "" || eventValues[v[1]]) &&
		(v[2] == "" || stageValues[v[2]]) &&
		(v[3] == "" || validCause(v[3]) || resolveResponseCause(v[3])) &&
		(v[4] == "" || dispositionValues[v[4]])
}
func validCause(value string) bool {
	return causeValues[value] || len(value) == 8 && strings.HasPrefix(value, "http-") && value[5] >= '1' && value[5] <= '5' && value[6] >= '0' && value[6] <= '9' && value[7] >= '0' && value[7] <= '9'
}
func validSeverity(number uint64, text string) bool {
	return (number == 5 && text == "DEBUG") || (number == 9 && text == "INFO") || (number == 17 && text == "ERROR")
}
func complete(r Receipt, e contract.BatchEnvelopeV1) bool {
	return r.BatchID == e.BatchID && r.FirstSequence == e.FirstSequence && r.LastSequence == e.LastSequence && (r.Disposition == "accepted" || r.Disposition == "replayed" || r.Disposition == "refused") && !r.ReceivedAt.IsZero() && r.StreamReceiptID != ""
}
func uint64v(s string) (uint64, bool)               { v, e := strconv.ParseUint(s, 10, 64); return v, e == nil }
func canonicalUint64(raw string, value uint64) bool { return strconv.FormatUint(value, 10) == raw }
func mustDecode(s string) []byte {
	v, e := base64.RawURLEncoding.DecodeString(s)
	if e != nil || base64.RawURLEncoding.EncodeToString(v) != s {
		return nil
	}
	return v
}
func canonicalPayload(resources []contract.ResourceLogsV1) []byte {
	result := make([]any, 0, len(resources))
	for _, resource := range resources {
		logs := make([]any, 0, len(resource.ScopeLogs))
		for _, scope := range resource.ScopeLogs {
			records := make([]any, 0, len(scope.LogRecords))
			for _, record := range scope.LogRecords {
				records = append(records, map[string]any{"attributes": canonicalAttributes(record.Attributes), "severityNumber": record.SeverityNumber, "severityText": record.SeverityText, "timeUnixNano": record.TimeUnixNano})
			}
			logs = append(logs, map[string]any{"logRecords": records, "scope": map[string]any{}})
		}
		result = append(result, map[string]any{"resource": map[string]any{"attributes": canonicalAttributes(resource.Resource.Attributes)}, "scopeLogs": logs})
	}
	encoded, _ := json.Marshal(result)
	return encoded
}
func canonicalAttributes(attributes []contract.AttributeV1) []any {
	result := make([]any, 0, len(attributes))
	for _, attribute := range attributes {
		result = append(result, map[string]any{"key": attribute.Key, "value": map[string]any{"stringValue": attribute.Value.StringValue}})
	}
	return result
}
func canonicalLoss(intervals []contract.LossIntervalV1) []byte {
	result := make([]any, 0, len(intervals))
	for _, interval := range intervals {
		result = append(result, map[string]any{"firstSequence": interval.FirstSequence, "lastSequence": interval.LastSequence, "reason": interval.Reason, "severity": interval.Severity})
	}
	encoded, _ := json.Marshal(result)
	return encoded
}
func signedInput(e contract.BatchEnvelopeV1) []byte {
	id, err := canonicalid.Read(e.BatchID)
	if err != nil {
		return nil
	}
	first, ok := uint64v(e.FirstSequence)
	if !ok {
		return nil
	}
	last, ok := uint64v(e.LastSequence)
	if !ok {
		return nil
	}
	count, ok := uint64v(e.RecordCount)
	if !ok {
		return nil
	}
	var integers [3][8]byte
	binary.BigEndian.PutUint64(integers[0][:], first)
	binary.BigEndian.PutUint64(integers[1][:], last)
	binary.BigEndian.PutUint64(integers[2][:], count)
	frames := [][]byte{[]byte(e.SchemaID), id[:], integers[0][:], integers[1][:], integers[2][:], mustDecode(e.LossLedgerSHA256), mustDecode(e.UncompressedPayloadSHA256)}
	if len(frames) != contract.EndpointLogStreamV1SignedEnvelopeFrames {
		return nil
	}
	out := make([]byte, 0)
	for _, frame := range frames {
		if len(frame) > int(^uint16(0)) {
			return nil
		}
		var length [2]byte
		binary.BigEndian.PutUint16(length[:], uint16(len(frame))) // #nosec G115 -- guarded by the uint16 bound above.
		out = append(out, length[:]...)
		out = append(out, frame...)
	}
	return out
}
