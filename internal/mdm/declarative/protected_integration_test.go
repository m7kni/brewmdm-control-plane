package declarative

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Issue #1723: a relay's authentication header is carried inline on the device
// wire, so the value is sealed beside the payload, held in the stored revision
// only as a reference, and opened only when the declaration is served. The
// custody here is the production one: an instance DEK manager over static keys.

const (
	relayIdentifier      = "com.example.network.relay"
	otherRelayIdentifier = "com.example.network.relay.other"
)

type relayFixture struct {
	accountCredentialFixture
	device mdmboundary.EnrolmentChannel
}

// relayManager is the production custody over pool. material fills its wrapping key.
func relayManager(t *testing.T, pool *pgxpool.Pool, material byte) *brewcrypto.InstanceDEKManager {
	t.Helper()
	var instance string
	if err := pool.QueryRow(t.Context(), `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{material}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func newRelayFixture(t *testing.T) relayFixture {
	t.Helper()
	f := newAccountCredentialFixture(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		if _, err := f.harness.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id='operator-device-a'`)
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.network.relay"]}}}'::jsonb WHERE id=$1`, f.enrolmentA)
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentA)
	signer, err := x509.ParseCertificate(declarativeSignerDER)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signer.Raw)
	lineage := sha256.Sum256([]byte("synthetic-relay-lineage"))
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, lineage[:])
	const syntheticProfileListRight = 1
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,$2)`, lineage[:], syntheticProfileListRight)
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,$4)`, digest[:], signer.Raw, "operator-device-a", signer.NotAfter)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], lineage[:])
	if err := f.engine.Enable(ctx, f.enrolmentA, "test"); err != nil {
		t.Fatal(err)
	}
	// The server prepares its envelope at start; nothing in a save or a serve does.
	manager := relayManager(t, f.harness.ApplicationPool(), 0x42)
	if err := manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	f.service = f.service.WithProtectedValueCustody(manager)
	f.engine = f.engine.WithProtectedValueCustody(manager)
	return relayFixture{accountCredentialFixture: f, device: mdmboundary.EnrolmentChannel{NormalisedID: "operator-device-a", DeviceChannelID: "operator-device-a", Type: "device"}}
}

func relayRequest(identifier string, request OperatorSaveRequest) OperatorSaveRequest {
	request.DeclarationClass, request.DeclarationType, request.Identifier = "configuration", protectedRelayType, identifier
	return request
}

func (f relayFixture) save(t *testing.T, request OperatorSaveRequest, key string) (string, error) {
	t.Helper()
	return f.accountCredentialFixture.save(t, relayRequest(relayIdentifier, request), key)
}

func (f relayFixture) serveRequest(identifier string) Request {
	return Request{EnrolmentID: f.enrolmentA, SignerCertificateDER: append([]byte(nil), declarativeSignerDER...), Channel: f.device, Endpoint: "declaration/configuration/" + identifier}
}

func (f relayFixture) serveRelay(t *testing.T) ([]byte, error) {
	t.Helper()
	response, err := f.engine.Serve(context.Background(), f.serveRequest(relayIdentifier))
	return response.Body, err
}

// servedRelay is the server token and the header fields of a served relay.
func servedRelay(t *testing.T, body []byte) (string, map[string]string) {
	t.Helper()
	var envelope struct {
		ServerToken string
		Payload     struct {
			Relays []struct{ AdditionalHTTPHeaderFields map[string]string }
		}
	}
	if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.Payload.Relays) != 1 {
		t.Fatalf("served relay body is %d bytes: %v", len(body), err)
	}
	return envelope.ServerToken, envelope.Payload.Relays[0].AdditionalHTTPHeaderFields
}

// requireAuthorization checks the served header and returns the server token.
func (f relayFixture) requireAuthorization(t *testing.T, step, want string) string {
	t.Helper()
	body, err := f.serveRelay(t)
	if err != nil {
		t.Fatalf("%s: serve relay: %v", step, err)
	}
	token, headers := servedRelay(t, body)
	if headers["Authorization"] != want {
		t.Fatalf("%s: served Authorization = %q, want %q", step, headers["Authorization"], want)
	}
	return token
}

func (f relayFixture) storedPayload(t *testing.T, id string) string {
	t.Helper()
	var stored string
	if err := f.harness.AdminPool().QueryRow(t.Context(), `SELECT r.payload::text FROM mdm_declaration_revisions r JOIN mdm_declarations d ON d.current_revision_id=r.id WHERE d.id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return stored
}

// leaks reads every table but the sealed rows for a needle, as text and as the
// hexadecimal a bytea column prints as.
func (f relayFixture) leaks(t *testing.T, needle string) []string {
	t.Helper()
	rows, err := f.harness.AdminPool().Query(context.Background(), `SELECT table_name::text FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' AND table_name <> 'mdm_declaration_protected_values'`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, name := range tables {
		var hit bool
		query := "SELECT EXISTS (SELECT 1 FROM " + pgx.Identifier{"public", name}.Sanitize() + " t WHERE t::text LIKE '%' || $1::text || '%' OR t::text LIKE '%' || encode(convert_to($1::text, 'UTF8'), 'hex') || '%')"
		if err := f.harness.AdminPool().QueryRow(context.Background(), query, needle).Scan(&hit); err != nil {
			t.Fatal(err)
		}
		if hit {
			found = append(found, name)
		}
	}
	return found
}

func setAuthorization(value string) []ProtectedValueInput {
	return []ProtectedValueInput{{Header: "Authorization", Value: value}}
}

var (
	keepAuthorization   = []ProtectedValueInput{{Header: "Authorization", Keep: true}}
	removeAuthorization = []ProtectedValueInput{{Header: "Authorization", Remove: true}}
)

func TestRelayAuthenticationHeaderIsSealedAndOnlyServedToTheDevice(t *testing.T) {
	f := newRelayFixture(t)
	logs := captureDefaultLog(t)
	ctx := context.Background()
	const first, second, third = "Bearer SYNTHETIC-RELAY-TOKEN-ONE", "Bearer SYNTHETIC-RELAY-TOKEN-TWO", "Bearer SYNTHETIC-RELAY-TOKEN-THREE"
	payload := []byte(relayOnlyPayload)
	renamed := []byte(strings.Replace(relayOnlyPayload, "Fixture relay", "Renamed relay", 1))

	// The relay starts plain. The very payload it was saved with then takes a
	// header, and the header is rotated again and again on that same payload.
	// Comparing the payload as sent with the stored revisions would refuse each.
	id, err := f.save(t, OperatorSaveRequest{Payload: payload, EnrolmentIDs: []string{f.enrolmentA.String()}}, "relay-create-key-0001")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	plainToken := f.requireAuthorization(t, "plain", "")
	tokens := []string{plainToken}
	for index, value := range []string{first, second, third, third} {
		if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: payload, ProtectedValues: setAuthorization(value)}, fmt.Sprintf("relay-rotate-key-000%d", index)); err != nil {
			t.Fatalf("rotation %d: %v", index, err)
		}
		token := f.requireAuthorization(t, "rotation", value)
		if slices.Contains(tokens, token) {
			t.Fatal("a value-only revision kept a server token, so devices would not refetch")
		}
		tokens = append(tokens, token)
	}
	if stored := f.storedPayload(t, id); strings.Contains(stored, "SYNTHETIC") || !strings.Contains(stored, protectedReferencePrefix) {
		t.Fatalf("stored revision payload = %s, want only a reference", stored)
	}
	// The last two rotations submit the same request under different replay
	// identifiers. Their stored custody fingerprints must not be linkable.
	var fingerprints [2][]byte
	for i := range fingerprints {
		key := fmt.Sprintf("relay-rotate-key-000%d", i+2)
		digest := operatorIdempotencyDigest(uuid.MustParse(f.session.UserID), key)
		if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT request_fingerprint FROM mdm_declaration_operator_receipts WHERE idempotency_digest=$1`, digest[:]).Scan(&fingerprints[i]); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(fingerprints[0], fingerprints[1]) {
		t.Fatal("distinct replay identifiers have the same protected fingerprint")
	}

	// An exact replay of a rotation is its receipt; another value under the key conflicts.
	replay := OperatorSaveRequest{DeclarationID: id, Payload: payload, ProtectedValues: setAuthorization(third)}
	if _, err := f.save(t, replay, "relay-rotate-key-0003"); err != nil {
		t.Fatalf("replay: %v", err)
	}
	replay.ProtectedValues = setAuthorization(first)
	if _, err := f.save(t, replay, "relay-rotate-key-0003"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("another value under a used key error = %v, want ErrOperatorConflict", err)
	}

	// An ordinary edit that says nothing of the header is refused and named,
	// never saved without it.
	_, err = f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: renamed}, "relay-silent-key-0001")
	if refused, ok := OperatorProtectedHeaderRefusal(err); !ok || refused.Cause != ProtectedHeaderDecisionRequired || refused.KeyPath != "Relays.0.AdditionalHTTPHeaderFields.Authorization" {
		t.Fatalf("silent drop = %+v, %v", refused, err)
	}
	f.requireAuthorization(t, "after a refused edit", third)

	// The same edit keeps the header by name, and the stored value still opens
	// from the new revision.
	if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: renamed, ProtectedValues: keepAuthorization}, "relay-keep-key-000001"); err != nil {
		t.Fatalf("keep: %v", err)
	}
	f.requireAuthorization(t, "keep", third)
	if !strings.Contains(f.storedPayload(t, id), "Renamed relay") {
		t.Fatal("the kept edit was not stored")
	}

	// A kept value is never redirected.
	moved := []byte(strings.Replace(string(renamed), "relay.example.test", "other.example.test", 1))
	_, err = f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: moved, ProtectedValues: keepAuthorization}, "relay-moved-key-00001")
	if refused, ok := OperatorProtectedHeaderRefusal(err); !ok || refused.Cause != ProtectedHeaderValueRequired {
		t.Fatalf("redirected keep = %+v, %v", refused, err)
	}
	f.requireAuthorization(t, "after a refused redirect", third)

	// An explicit removal returns to the payload the relay was first saved with.
	if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: payload, ProtectedValues: removeAuthorization}, "relay-remove-key-0001"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if f.requireAuthorization(t, "remove", "") != plainToken {
		t.Fatal("removal did not select the header-free revision again")
	}
	// An ordinary duplicate revision still conflicts.
	if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: payload}, "relay-duplicate-key-01"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("duplicate revision error = %v, want ErrOperatorConflict", err)
	}

	// Withdraw: the device is no longer served the declaration at all.
	if _, err := f.service.Unassign(ctx, f.session, id, f.enrolmentA.String(), "relay-withdraw-key-001"); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if _, err := f.serveRelay(t); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("serve after withdrawal error = %v, want not found", err)
	}

	// Nothing but the sealed rows, and the device wire, ever held a value. The
	// probe table shows the scan reads a bytea column as well as text.
	exec := func(sql string, args ...any) {
		if _, err := f.harness.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	const probe = "SYNTHETIC-LEAK-PROBE"
	exec(`CREATE TABLE public.relay_leak_probe (value bytea)`)
	exec(`INSERT INTO public.relay_leak_probe VALUES (convert_to('x' || $1::text, 'UTF8'))`, probe)
	if hits := f.leaks(t, probe); !slices.Equal(hits, []string{"relay_leak_probe"}) {
		t.Fatalf("leak scan control found %v, want the probe table", hits)
	}
	exec(`DROP TABLE public.relay_leak_probe`)
	for _, needle := range []string{"SYNTHETIC-RELAY-TOKEN-ONE", "SYNTHETIC-RELAY-TOKEN-TWO", "SYNTHETIC-RELAY-TOKEN-THREE"} {
		if hits := f.leaks(t, needle); len(hits) != 0 {
			t.Fatalf("%s reached %v", needle, hits)
		}
		if strings.Contains(logs.String(), needle) {
			t.Fatal("a value reached the log")
		}
		var plain bool
		if err := f.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_protected_values WHERE position(convert_to($1::text, 'UTF8') IN ciphertext) > 0)`, needle).Scan(&plain); err != nil || plain {
			t.Fatalf("a sealed row holds the plain value: %v, %v", plain, err)
		}
	}
}

func TestRelayProtectedAssignmentRequiresBrowserOwner(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	ctx := t.Context()
	if !f.service.ProtectedRelayWriteEligible(ctx, f.session) {
		t.Fatal("current browser Owner is not eligible for protected relay authoring")
	}
	agent := auth.Session{UserID: f.session.UserID, AgentGrant: &auth.AgentGrant{}}
	if f.service.ProtectedRelayWriteEligible(ctx, agent) {
		t.Fatal("an agent inherited its issuer's protected relay authoring eligibility")
	}
	target := f.enrolmentA.String()
	id, err := f.save(t, OperatorSaveRequest{
		Payload: []byte(relayOnlyPayload), EnrolmentIDs: []string{target},
		ProtectedValues: setAuthorization("SYNTHETIC-ASSIGNMENT-VALUE"),
	}, "relay-assignment-create-01")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Unassign(ctx, f.session, id, target, "relay-assignment-remove-01"); err != nil {
		t.Fatal(err)
	}
	setRole := func(t *testing.T, role string) {
		t.Helper()
		if _, err := f.harness.AdminPool().Exec(t.Context(), `UPDATE access_assignments SET role=$1 WHERE user_id=$2`, role, f.session.UserID); err != nil {
			t.Fatal(err)
		}
	}
	setRole(t, "admin")
	if !f.service.ProtectedRelayWriteEligible(ctx, f.session) {
		t.Fatal("Admin cannot author protected relays")
	}
	setRole(t, "operator")
	if f.service.ProtectedRelayWriteEligible(ctx, f.session) {
		t.Fatal("the session kept protected relay authoring eligibility after losing administrative access")
	}
	const assignmentKey = "relay-assignment-owner-01"
	if result, err := f.service.Assign(ctx, f.session, id, target, assignmentKey); !errors.Is(err, ErrOperatorForbidden) || len(result.Body) != 0 {
		t.Fatalf("protected assignment by Operator: status %d, %d bytes, error %v", result.Status, len(result.Body), err)
	}
	setRole(t, "owner")
	assigned, err := f.service.Assign(ctx, f.session, id, target, assignmentKey)
	if err != nil || assigned.Status != 200 {
		t.Fatalf("protected assignment by Owner: status %d, error %v", assigned.Status, err)
	}
	f.requireAuthorization(t, "current assigned revision", "SYNTHETIC-ASSIGNMENT-VALUE")

	t.Run("receipt retains original assignment class", func(t *testing.T) {
		ctx := t.Context()
		ordinaryFingerprint, err := assignmentFingerprint("assign", id, target)
		if err != nil {
			t.Fatal(err)
		}
		readReceipt := func(key string, want OperatorResult) []byte {
			t.Helper()
			digest := operatorIdempotencyDigest(uuid.MustParse(f.session.UserID), key)
			var fingerprint, body []byte
			var status int
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT request_fingerprint, response_status, response_json FROM mdm_declaration_operator_receipts WHERE idempotency_digest=$1`, digest[:]).Scan(&fingerprint, &status, &body); err != nil {
				t.Fatal(err)
			}
			if status != want.Status || !bytes.Equal(body, want.Body) {
				t.Fatalf("stored receipt: status %d, want %d, body matches %t", status, want.Status, bytes.Equal(body, want.Body))
			}
			return fingerprint
		}
		protectedFingerprint := readReceipt(assignmentKey, assigned)
		if bytes.Equal(protectedFingerprint, ordinaryFingerprint[:]) {
			t.Error("protected assignment receipt did not record a distinct effect class")
		}

		// After an ordinary revision and withdrawal, the same authorised Owner
		// still gets the historical receipt, not a new assignment or audit event.
		if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: []byte(relayOnlyPayload), ProtectedValues: removeAuthorization}, "relay-assignment-plain-revision"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Unassign(ctx, f.session, id, target, "relay-assignment-withdraw-02"); err != nil {
			t.Fatal(err)
		}
		before := operatorEffects(t, f.operatorFixture)
		replayed, err := f.service.Assign(ctx, f.session, id, target, assignmentKey)
		if err != nil || replayed.Status != assigned.Status || !bytes.Equal(replayed.Body, assigned.Body) {
			t.Fatalf("historical receipt replay: status %d, error %v", replayed.Status, err)
		}
		requireOperatorEffectsUnchanged(t, f.operatorFixture, before)

		t.Run("historical protected replay requires current administrative role", func(t *testing.T) {
			// The browser session is unchanged; only its current role is lost.
			setRole(t, "operator")
			before := operatorEffects(t, f.operatorFixture)
			refused, err := f.service.Assign(t.Context(), f.session, id, target, assignmentKey)
			if !errors.Is(err, ErrOperatorForbidden) || refused.Status != 0 || len(refused.Body) != 0 {
				t.Errorf("historical protected replay after Owner demotion: status %d, %d bytes, error %v; want forbidden with no receipt", refused.Status, len(refused.Body), err)
			}
			requireOperatorEffectsUnchanged(t, f.operatorFixture, before)
		})
		setRole(t, "owner")

		const ordinaryKey = "relay-assignment-plain-01"
		ordinary, err := f.service.Assign(ctx, f.session, id, target, ordinaryKey)
		if err != nil || ordinary.Status != assigned.Status || !bytes.Equal(ordinary.Body, assigned.Body) {
			t.Fatalf("ordinary assignment: status %d, error %v", ordinary.Status, err)
		}
		if got := readReceipt(ordinaryKey, ordinary); !bytes.Equal(got, ordinaryFingerprint[:]) {
			t.Fatal("ordinary assignment receipt fingerprint changed")
		}
	})
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp() WHERE id=$1`, f.session.ID); err != nil {
		t.Fatal(err)
	}
	if f.service.ProtectedRelayWriteEligible(ctx, f.session) {
		t.Fatal("an expired session kept protected relay authoring eligibility")
	}
}

// A protected receipt is replayed only with working instance custody. The
// ordinary save receipt remains usable without that custody.
func TestRelaySaveReceiptRequiresCustodyForExactProtectedReplay(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	ctx := t.Context()
	plain := relayRequest(otherRelayIdentifier, OperatorSaveRequest{
		Payload: []byte(relayOnlyPayload), EnrolmentIDs: []string{f.enrolmentA.String()},
	})
	protected := relayRequest(relayIdentifier, OperatorSaveRequest{
		Payload: []byte(relayOnlyPayload), EnrolmentIDs: []string{f.enrolmentA.String()},
		ProtectedValues: setAuthorization("SYNTHETIC-RECEIPT-VALUE"),
	})
	const plainKey, protectedKey = "relay-receipt-plain-01", "relay-receipt-protected-01"
	ordinary, err := f.service.Save(ctx, f.session, plain, plainKey)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := f.service.Save(ctx, f.session, protected, protectedKey)
	if err != nil {
		t.Fatal(err)
	}
	bare := NewOperatorService(f.harness.ApplicationPool(), f.service.appender, false, accountAssetOrigin)
	if replay, err := bare.Save(ctx, f.session, plain, plainKey); err != nil || replay.Status != ordinary.Status || !bytes.Equal(replay.Body, ordinary.Body) {
		t.Fatalf("ordinary receipt without custody: status %d, error %v", replay.Status, err)
	}
	if replay, err := bare.Save(ctx, f.session, protected, protectedKey); !errors.Is(err, ErrOperatorUnavailable) || len(replay.Body) != 0 {
		t.Fatalf("protected replay without custody: status %d, %d bytes, error %v", replay.Status, len(replay.Body), err)
	}
	reopened := NewOperatorService(f.harness.ApplicationPool(), f.service.appender, false, accountAssetOrigin).
		WithProtectedValueCustody(relayManager(t, f.harness.ApplicationPool(), 0x42))
	if replay, err := reopened.Save(ctx, f.session, protected, protectedKey); err != nil || replay.Status != saved.Status || !bytes.Equal(replay.Body, saved.Body) {
		t.Fatalf("exact protected replay: status %d, error %v", replay.Status, err)
	}
}

// Saving and serving need one connection between them and their custody. Opening
// the envelope on the pool while the transaction holds the only connection would
// wait until the context ends.
func TestRelayProtectedValuesNeedOneConnection(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	config := f.harness.ApplicationPool().Config()
	config.MaxConns, config.MinConns = 1, 0
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	manager := relayManager(t, pool, 0x42)
	service := NewOperatorService(pool, audit.NewPostgresAppender(), false, accountAssetOrigin).WithProtectedValueCustody(manager)
	engine := NewPostgresEngine(pool, false, accountAssetOrigin).WithProtectedValueCustody(manager)

	// Control: the plain path already runs on one connection.
	created, err := service.Save(ctx, f.session, relayRequest(relayIdentifier, OperatorSaveRequest{Payload: []byte(relayOnlyPayload), EnrolmentIDs: []string{f.enrolmentA.String()}}), "relay-one-create-0001")
	if err != nil {
		t.Fatalf("plain create on one connection: %v", err)
	}
	if _, err := engine.Serve(ctx, f.serveRequest(relayIdentifier)); err != nil {
		t.Fatalf("plain serve on one connection: %v", err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(created.Body, &receipt); err != nil {
		t.Fatal(err)
	}
	values := []ProtectedValueInput{{Header: "Authorization", Value: "Bearer SYNTHETIC-ONE"}, {Header: "X-Relay-Key", Value: "SYNTHETIC-TWO"}}
	if _, err := service.Save(ctx, f.session, relayRequest(relayIdentifier, OperatorSaveRequest{DeclarationID: receipt.DeclarationID, Payload: []byte(relayOnlyPayload), ProtectedValues: values}), "relay-one-save-000001"); err != nil {
		t.Fatalf("protected save on one connection: %v", err)
	}
	response, err := engine.Serve(ctx, f.serveRequest(relayIdentifier))
	if err != nil {
		t.Fatalf("protected serve on one connection: %v", err)
	}
	if _, got := servedRelay(t, response.Body); len(got) != 2 || got["Authorization"] != values[0].Value || got["X-Relay-Key"] != values[1].Value {
		t.Fatalf("served headers = %v, want both values", got)
	}
	if pool.Stat().AcquiredConns() != 0 || pool.Stat().CanceledAcquireCount() != 0 {
		t.Fatal("a connection was retained, or a second one was waited for")
	}
}

func TestRelayProtectedValueRefusals(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	const synthetic = "Bearer SYNTHETIC-RELAY-TOKEN"
	targets := []string{f.enrolmentA.String()}
	withHeader := func(value string) []byte {
		return []byte(strings.Replace(storedRelay, testReference, value, 1))
	}

	// AC3: the unprotected field still refuses a credential header.
	if _, err := f.save(t, OperatorSaveRequest{Payload: withHeader(synthetic), EnrolmentIDs: targets}, "relay-plain-key-00001"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("plain Authorization error = %v, want ErrOperatorInvalidRequest", err)
	}
	// No client supplies a reference, spelt out or escaped.
	for key, spelt := range map[string]string{"relay-forged-plain-key": testReference, "relay-forged-escape-key": escapedReference} {
		if _, err := f.save(t, OperatorSaveRequest{Payload: withHeader(spelt), EnrolmentIDs: targets}, key); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%s error = %v, want ErrOperatorInvalidRequest", key, err)
		}
	}
	id, err := f.save(t, OperatorSaveRequest{Payload: []byte(relayOnlyPayload), EnrolmentIDs: targets, ProtectedValues: setAuthorization(synthetic)}, "relay-owner-key-00001")
	if err != nil {
		t.Fatal(err)
	}
	// Not even the declaration's own stored payload, sent back with an edit.
	echoed := []byte(strings.Replace(f.storedPayload(t, id), "Fixture", "Echoed", 1))
	for key, inputs := range map[string][]ProtectedValueInput{"relay-echo-plain-key": nil, "relay-echo-keep-key-1": keepAuthorization} {
		if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, Payload: echoed, ProtectedValues: inputs}, key); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%s error = %v, want ErrOperatorInvalidRequest", key, err)
		}
	}
	f.requireAuthorization(t, "after refusals", synthetic)

	// Unavailable custody refuses, rather than storing the value or a reference.
	bare := f.accountCredentialFixture
	bare.service = NewOperatorService(f.harness.ApplicationPool(), f.service.appender, false, accountAssetOrigin)
	request := relayRequest("com.example.network.relay.bare", OperatorSaveRequest{Payload: []byte(relayOnlyPayload), EnrolmentIDs: targets, ProtectedValues: setAuthorization(synthetic)})
	if _, err := bare.save(t, request, "relay-bare-key-000001"); !errors.Is(err, ErrOperatorUnavailable) {
		t.Fatalf("save without custody error = %v, want ErrOperatorUnavailable", err)
	}
	// Custody that is absent or cannot open the envelope is retried: the device
	// is not told the declaration is gone.
	for name, custody := range map[string]ProtectedValueCustody{"absent": nil, "wrong wrapping key": relayManager(t, f.harness.ApplicationPool(), 0x43)} {
		engine := NewPostgresEngine(f.harness.ApplicationPool(), false, accountAssetOrigin).WithProtectedValueCustody(custody)
		var logs bytes.Buffer
		ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
		response, err := engine.Serve(ctx, f.serveRequest(relayIdentifier))
		retryable := errors.Is(err, ErrProtectedValueUnavailable)
		notFound := errors.Is(err, ErrDeclarationNotFound)
		namesDeclaration := err != nil && strings.Contains(err.Error(), relayIdentifier)
		if !retryable || notFound || len(response.Body) != 0 || !namesDeclaration {
			t.Fatalf("%s custody: body %d bytes, retryable = %t, not found = %t, names declaration = %t", name, len(response.Body), retryable, notFound, namesDeclaration)
		}
		found := false
		for line := range bytes.SplitSeq(logs.Bytes(), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var entry struct {
				Message    string `json:"msg"`
				Identifier string `json:"declaration_identifier"`
				Permanent  *bool  `json:"permanent"`
			}
			if err := json.Unmarshal(line, &entry); err != nil {
				t.Fatalf("%s custody: invalid structured engine diagnostic", name)
			}
			if entry.Message == "declaration not served: its protected value cannot be opened" &&
				entry.Identifier == relayIdentifier && entry.Permanent != nil && !*entry.Permanent {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s custody: missing engine diagnostic for a retryable protected-value failure", name)
		}
		if strings.Contains(strings.ToUpper(logs.String()), strings.TrimPrefix(synthetic, "Bearer ")) {
			t.Fatalf("%s custody: engine logs disclosed the Relay sentinel", name)
		}
	}
}

// A value opens only at the declaration, relay and header it was sealed for.
// The references here are moved as a hostile database writer would move them.
func TestRelayProtectedReferenceDoesNotOpenWhereItWasNotSealed(t *testing.T) {
	f := newRelayFixture(t)
	ctx := context.Background()
	const synthetic = "Bearer SYNTHETIC-RELAY-TOKEN"
	targets := []string{f.enrolmentA.String()}
	id, err := f.save(t, OperatorSaveRequest{Payload: []byte(relayOnlyPayload), EnrolmentIDs: targets, ProtectedValues: setAuthorization(synthetic)}, "relay-bound-key-00001")
	if err != nil {
		t.Fatal(err)
	}
	stored := f.storedPayload(t, id)
	start := strings.Index(stored, protectedReferencePrefix)
	if start < 0 {
		t.Fatalf("stored payload %s holds no reference", stored)
	}
	reference := stored[start : start+len(testReference)]
	resolve := func(payload string) (string, error) {
		var out []byte
		err := pgx.BeginTxFunc(ctx, f.harness.ApplicationPool(), pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			out, err = resolveProtected(ctx, tx, f.engine.protectedCustody, protectedRelayType, relayIdentifier, []byte(payload))
			return err
		})
		return string(out), err
	}
	if out, err := resolve(stored); err != nil || !strings.Contains(out, synthetic) {
		t.Fatalf("control: the reference does not open in place: %v", err)
	}
	for name, payload := range map[string]string{
		"another header": `{"Relays":[{"AdditionalHTTPHeaderFields":{"Proxy-Authorization":"` + reference + `"}}]}`,
		"another relay":  `{"Relays":[{},{"AdditionalHTTPHeaderFields":{"Authorization":"` + reference + `"}}]}`,
		"an unknown id":  `{"Relays":[{"AdditionalHTTPHeaderFields":{"Authorization":"` + protectedReferencePrefix + uuid.NewString() + `"}}]}`,
		"outside":        `{"VisibleName":"` + reference + `","Relays":[{}]}`,
		"malformed":      `{"Relays":[{"AdditionalHTTPHeaderFields":{"Authorization":"` + reference + `x"}}]}`,
	} {
		if out, err := resolve(payload); !errors.Is(err, ErrProtectedValueUnavailable) || !errors.Is(err, ErrDeclarationNotFound) || out != "" || !strings.Contains(err.Error(), relayIdentifier) {
			t.Fatalf("%s: resolved to %d bytes, error = %v, want a permanent refusal naming the declaration", name, len(out), err)
		}
	}
	// A row copied from another declaration: the id resolves, its binding does not.
	other, err := f.accountCredentialFixture.save(t, relayRequest(otherRelayIdentifier, OperatorSaveRequest{Payload: []byte(strings.Replace(relayOnlyPayload, "Fixture", "Other", 1)), EnrolmentIDs: targets, ProtectedValues: setAuthorization("Bearer SYNTHETIC-OTHER")}), "relay-other-key-00001")
	if err != nil {
		t.Fatal(err)
	}
	copied := uuid.NewString()
	if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declaration_protected_values (id, declaration_id, dek_generation, aad_version, nonce, ciphertext, tag)
SELECT $1::uuid, $2::uuid, dek_generation, aad_version, nonce, ciphertext, tag FROM mdm_declaration_protected_values WHERE declaration_id=$3::uuid`, copied, id, other); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(`{"Relays":[{"AdditionalHTTPHeaderFields":{"Authorization":"` + protectedReferencePrefix + copied + `"}}]}`); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("another declaration's sealed row error = %v, want a permanent refusal", err)
	}

	// A permanent failure withholds its own declaration and no other.
	if _, err := f.harness.AdminPool().Exec(ctx, `DELETE FROM mdm_declaration_protected_values WHERE declaration_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	logs := captureDefaultLog(t)
	if body, err := f.serveRelay(t); !errors.Is(err, ErrDeclarationNotFound) || len(body) != 0 {
		t.Fatalf("serve with no sealed row: %d bytes, %v, want not found", len(body), err)
	}
	if !strings.Contains(logs.String(), relayIdentifier) || strings.Contains(logs.String(), "SYNTHETIC") {
		t.Fatalf("log = %s, want the withheld declaration named", logs)
	}
	if _, err := f.engine.Serve(ctx, f.serveRequest(otherRelayIdentifier)); err != nil {
		t.Fatalf("the device's other relay: %v", err)
	}
}

// An agent credential neither supplies a protected value nor revises a
// declaration that holds one: any revision carries, replaces or drops the
// credential, or changes where it is sent.
func TestRelayProtectedValuesFollowTheAgentsOwner(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	grant := newOperatorAgentGrant(t, f.operatorFixture)
	const synthetic = "Bearer SYNTHETIC-RELAY-TOKEN"
	id, err := f.save(t, OperatorSaveRequest{Payload: []byte(relayOnlyPayload), EnrolmentIDs: []string{f.enrolmentA.String()}, ProtectedValues: setAuthorization(synthetic)}, "relay-human-key-00001")
	if err != nil {
		t.Fatal(err)
	}
	renamed := []byte(strings.Replace(relayOnlyPayload, "Fixture", "Agent", 1))
	moved := []byte(strings.Replace(relayOnlyPayload, "relay.example.test", "other.example.test", 1))
	agentSave := func(request OperatorSaveRequest, key string) error {
		ctx, agent, _ := grant.admit(t, "POST /api/v1/mdm/declarations")
		_, err := f.service.Save(ctx, agent, relayRequest(relayIdentifier, request), key)
		return err
	}
	before := f.storedPayload(t, id)
	// A save that passes over the stored header is refused, as in a browser.
	for key, payload := range map[string][]byte{"relay-agent-edit-key1": renamed, "relay-agent-move-key1": moved} {
		if err := agentSave(OperatorSaveRequest{DeclarationID: id, Payload: payload}, key); err == nil || errors.Is(err, ErrOperatorForbidden) {
			t.Fatalf("%s error = %v, want a refusal that names the held header", key, err)
		}
	}
	if f.storedPayload(t, id) != before {
		t.Fatal("a refused agent save changed the stored revision")
	}
	f.requireAuthorization(t, "after refused agent saves", synthetic)
	if err := agentSave(OperatorSaveRequest{DeclarationID: id, Payload: renamed, ProtectedValues: keepAuthorization}, "relay-agent-keep-key1"); err != nil {
		t.Fatalf("agent keeping the header: %v", err)
	}
	f.requireAuthorization(t, "after an agent kept it", synthetic)
	if err := agentSave(OperatorSaveRequest{DeclarationID: id, Payload: []byte(relayOnlyPayload), ProtectedValues: setAuthorization("Bearer SYNTHETIC-AGENT")}, "relay-agent-value-key"); err != nil {
		t.Fatalf("agent replacing the header: %v", err)
	}
	f.requireAuthorization(t, "after an agent replaced it", "Bearer SYNTHETIC-AGENT")
	if err := agentSave(OperatorSaveRequest{DeclarationID: id, Payload: renamed, ProtectedValues: removeAuthorization}, "relay-agent-remove-ky"); err != nil {
		t.Fatalf("agent removing the header: %v", err)
	}
	if err := agentSave(OperatorSaveRequest{DeclarationID: id, Payload: []byte(relayOnlyPayload)}, "relay-agent-plain-key"); err != nil {
		t.Fatalf("agent edit of a plain relay: %v", err)
	}
	// The value is as safe as the Owner behind the credential.
	ctx, agent, _ := grant.admit(t, "POST /api/v1/mdm/declarations")
	if _, err := f.harness.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`, grant.token); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Save(ctx, agent, relayRequest(relayIdentifier, OperatorSaveRequest{DeclarationID: id, Payload: renamed, ProtectedValues: setAuthorization(synthetic)}), "relay-agent-lost-key01"); !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("agent of a demoted Owner setting the header: %v, want ErrOperatorForbidden", err)
	}
}
