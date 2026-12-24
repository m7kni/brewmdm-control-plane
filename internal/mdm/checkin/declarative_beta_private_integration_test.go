package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestSignedPrivateBetaDeclarationReadback(t *testing.T) {
	t.Run("current-catalogue-custody", checkCurrentBetaCatalogueDelivery)
	const (
		kind         = "com.apple.configuration.softwareupdate.settings"
		identifier   = "com.example.private-beta-settings"
		endpoint     = "declaration/configuration/" + identifier
		firstMarker  = "SYNTHETIC-FIRST-BETA-READBACK"
		secondMarker = "SYNTHETIC-SECOND-BETA-READBACK"
		serverID     = "fixture-beta-server"
		serialNumber = "SYNTHETICBETA01"
		profileUUID  = "fixture-beta-profile"
		seeding      = "fixture-beta-seeding"
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	var enrolment, generation uuid.UUID
	var opens atomic.Int64
	// Synthetic private reader only. The application pool cannot read sealed
	// publication rows, and nothing here grants it that access. The fixture's
	// immutable bindings have no fallback to a newer record for an older token.
	var bindings sync.Map // exact PrivateBetaRevision to synthetic programme marker
	fixture := f.h.MigrationPool()
	credentialRevision := uuid.New()
	choiceID := uuid.New()
	receiptID := uuid.New()
	if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES($1,$2,$3,$4,$5,'macOS',$6)`, choiceID, serverID, credentialRevision, serialNumber, profileUUID, seeding); err != nil {
		t.Fatal("cannot seed fixture beta choice")
	}
	seedMaterial := func(t *testing.T, material uuid.UUID) {
		t.Helper()
		if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,'macOS',$4,1,1,$5,$6,$7)`,
			material, serverID, credentialRevision, seeding,
			bytes.Repeat([]byte{0x11}, 12), []byte("fixture-sealed-bytes"), bytes.Repeat([]byte{0x22}, 16)); err != nil {
			t.Fatal("cannot seed fixture beta material")
		}
		if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_beta_private_publications
 (choice_id,material_id,assignment_receipt_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
			choiceID, material, receiptID); err != nil {
			t.Fatal("cannot seed fixture beta publication receipt")
		}
	}
	declarationID := uuid.New()
	bind := func(t *testing.T, revisionID uuid.UUID, token string, material, gen uuid.UUID, value string) {
		t.Helper()
		if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_beta_revision_bindings
 (revision_id,declaration_id,server_token,enrolment_id,authentication_generation,choice_id,material_id,assignment_receipt_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT (revision_id,enrolment_id,authentication_generation) DO NOTHING`,
			revisionID, declarationID, token, enrolment, gen, choiceID, material, receiptID); err != nil {
			t.Fatalf("cannot seed fixture beta revision binding: %v", err)
		}
		bindings.Store(declarative.PrivateBetaRevision{
			EnrolmentID: enrolment, AuthenticationGeneration: gen, SignerSHA256: sha256.Sum256(f.cert.Raw),
			Identifier: identifier, ServerToken: token, MaterialID: material,
		}, value)
	}
	engine := declarative.NewPostgresEngine(f.pool, false).WithPrivateBetaMaterialReader(func(ctx context.Context, _ pgx.Tx, key declarative.PrivateBetaRevision) ([]byte, error) {
		opens.Add(1)
		value, found := bindings.Load(key)
		if !found {
			return nil, declarative.ErrDeclarationNotFound
		}
		// PostgreSQL must see our own channel lock in THIS transaction. A
		// second connection must not be able to take it while material opens.
		err := pgx.BeginFunc(ctx, f.h.ApplicationPool(), func(other pgx.Tx) error {
			acquired, err := mdmboundary.TryLockDeviceChannel(ctx, other, f.channel)
			if err == nil && acquired {
				return errors.New("private read outside lifecycle lock")
			}
			return err
		})
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"Description": "Fixture programme", "Token": value.(string)})
	})
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": serialNumber, "ProductName": "Mac14,2", "OSVersion": "27.0",
	}, http.StatusOK)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "signed-private-beta"), http.StatusOK)
	if err := f.pool.QueryRow(f.ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, f.channel).Scan(&enrolment, &generation); err != nil || generation == uuid.Nil {
		t.Fatal("no signed enrolment generation")
	}
	queries := mdmdb.New(f.pool)
	if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true}}); err != nil {
		t.Fatal("cannot seed supervision")
	}
	// Synthetic ADE projection only, not provider evidence or a bridge proof.
	if _, err := fixture.Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment); err != nil {
		t.Fatal("cannot seed the ADE projection")
	}
	if err := engine.Enable(f.ctx, enrolment, "private beta fixture"); err != nil {
		t.Fatal("cannot enable declarative management")
	}
	capabilities := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["` + kind + `"]}}}},"Errors":[]}`)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": capabilities,
	}, http.StatusOK)
	if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration',$2,$3)`, declarationID, kind, identifier); err != nil {
		t.Fatal("cannot seed declaration")
	}
	setRevision := func(t *testing.T, material uuid.UUID) (uuid.UUID, string) {
		t.Helper()
		revisionID := uuid.New()
		var token string
		if err := fixture.QueryRow(f.ctx, `WITH replacement AS (
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)
 VALUES($1,$2,jsonb_build_object('PrivateBetaMaterialToken', $3::text)) RETURNING id,server_token)
 UPDATE mdm_declarations SET current_revision_id=replacement.id FROM replacement WHERE mdm_declarations.id=$2
 RETURNING replacement.server_token`, revisionID, declarationID, material.String()).Scan(&token); err != nil || token == "" {
			t.Fatal("cannot select fixture revision")
		}
		return revisionID, token
	}
	first := uuid.New()
	seedMaterial(t, first)
	firstRevision, firstToken := setRevision(t, first)
	if _, err := fixture.Exec(f.ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declarationID, enrolment); err != nil {
		t.Fatal("cannot assign fixture revision")
	}
	bind(t, firstRevision, firstToken, first, generation, firstMarker)
	request := func(channel, path string) signedReply {
		return runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": path})
	}
	readback := func(t *testing.T, token, marker string) {
		t.Helper()
		reply := request(f.channel, endpoint)
		var got struct {
			Type, Identifier, ServerToken string
			Payload                       struct {
				Beta struct {
					ProgramEnrollment string
					RequireProgram    struct{ Description, Token string }
				}
			}
		}
		if reply.err != nil || reply.status != http.StatusOK || reply.contentType != "application/json" ||
			json.Unmarshal(reply.body, &got) != nil || got.Type != kind || got.Identifier != identifier || got.ServerToken != token ||
			got.Payload.Beta.ProgramEnrollment != "AlwaysOn" || got.Payload.Beta.RequireProgram.Token != marker ||
			got.Payload.Beta.RequireProgram.Description != "Fixture programme" || strings.Contains(string(reply.body), "PrivateBetaMaterialToken") {
			t.Fatalf("signed check-in did not return the exact private beta revision (HTTP %d); no body shown", reply.status)
		}
	}
	refuse := func(t *testing.T, reply signedReply, want int) {
		t.Helper()
		if reply.err != nil || reply.status != want || len(reply.body) != 0 {
			t.Fatalf("want empty HTTP %d for refused beta read, got HTTP %d", want, reply.status)
		}
	}
	readback(t, firstToken, firstMarker)
	readback(t, firstToken, firstMarker)
	t.Run("issuance-recorded-without-secrets", func(t *testing.T) {
		var count int
		var latestToken string
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*),
 (SELECT server_token FROM mdm_beta_declaration_issuances
  WHERE enrolment_id=$1 AND authentication_generation=$2 AND declaration_identifier=$3
  ORDER BY issued_seq DESC LIMIT 1)
 FROM mdm_beta_declaration_issuances
 WHERE enrolment_id=$1 AND authentication_generation=$2 AND declaration_identifier=$3`,
			enrolment, generation, identifier).Scan(&count, &latestToken); err != nil || count != 2 || latestToken != firstToken {
			t.Fatalf("expected 2 issuance rows for exact token, got count=%d err=%v", count, err)
		}
	})
	t.Run("metadata-stays-dark", func(t *testing.T) {
		for _, path := range []string{"tokens", "declaration-items"} {
			reply := request(f.channel, path)
			body := string(reply.body)
			if reply.err != nil || reply.status != http.StatusOK || strings.Contains(body, identifier) || strings.Contains(body, firstMarker) || strings.Contains(body, first.String()) {
				t.Fatalf("private beta reference or content escaped in %s", path)
			}
		}
	})
	t.Run("foreign-signer-and-channel", func(t *testing.T) {
		foreign, _ := issuedSignerTransport(t, f.h, graph.server)
		before := opens.Load()
		refuse(t, runSignedCheckin(f.ctx, foreign, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint}), http.StatusBadRequest)
		refuse(t, request("fixture-other-channel", endpoint), http.StatusBadRequest)
		refuse(t, request(f.channel, "declaration/asset/"+identifier), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("cross-scope fetch reached private material")
		}
	})
	t.Run("eligibility-not-retained", func(t *testing.T) {
		if _, err := fixture.Exec(f.ctx, `UPDATE mdm_enrolments SET ade=false WHERE id=$1`, enrolment); err != nil {
			t.Fatal("cannot change fixture eligibility")
		}
		before := opens.Load()
		refuse(t, request(f.channel, endpoint), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("ineligible fetch reached private material")
		}
		if _, err := fixture.Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment); err != nil {
			t.Fatal("cannot restore fixture eligibility")
		}

		// macOS 15.3 can advertise the Settings declaration, but Apple
		// doesn't support its Beta keys on Macs until macOS 15.4.
		if _, err := fixture.Exec(f.ctx, `UPDATE mdm_devices SET os_version='15.3' WHERE device_channel_id=$1`, f.channel); err != nil {
			t.Fatal("cannot seed out-of-scope Mac release")
		}
		refuse(t, request(f.channel, endpoint), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("unsupported Mac release reached private material")
		}
		if _, err := fixture.Exec(f.ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, f.channel); err != nil {
			t.Fatal("cannot restore Mac release")
		}
	})
	t.Run("generation-changed-after-signed-admission", func(t *testing.T) {
		next := uuid.New()
		bind(t, firstRevision, firstToken, first, next, firstMarker)
		rotated := make(chan error, 1)
		f.queries.arm("SELECT device_channel_id FROM mdm_enrolments WHERE id=$1", func(ctx context.Context) {
			rotated <- pgx.BeginFunc(ctx, fixture, func(tx pgx.Tx) error {
				if err := mdmboundary.LockDeviceChannel(ctx, tx, f.channel); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, next, f.channel); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment); err != nil {
					return err
				}
				// Keep every other precondition true to isolate the admission
				// comparison: fixture the same capabilities in the new generation.
				_, err := tx.Exec(ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,r.enrolment_id,r.report,r.report_digest,$2 FROM mdm_declaration_status_facts f
 JOIN mdm_declaration_status_reports r ON r.id=f.report_id
 WHERE f.enrolment_id=$3 AND f.path='management.client-capabilities' RETURNING id)
 UPDATE mdm_declaration_status_facts SET report_id=report.id FROM report
 WHERE enrolment_id=$3 AND path='management.client-capabilities'`, uuid.New(), next, enrolment)
				return err
			})
		})
		before := opens.Load()
		stale := request(f.channel, endpoint)
		select {
		case err := <-rotated:
			if err != nil {
				t.Fatal("could not rotate fixture generation while request was in flight")
			}
			generation = next
		default:
			t.Fatal("fixture did not reach the lifecycle lock")
		}
		refuse(t, stale, http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("stale generation reached private material")
		}
		// The same signer, revision and material still work for a newly
		// admitted request. Missing capabilities did not cause the refusal.
		readback(t, firstToken, firstMarker)
	})
	t.Run("rotation-and-withdrawal", func(t *testing.T) {
		second := uuid.New()
		if _, err := fixture.Exec(f.ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, first); err != nil {
			t.Fatal("cannot withdraw first fixture material")
		}
		before := opens.Load()
		refuse(t, request(f.channel, endpoint), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("withdrawn material reached private reader")
		}
		seedMaterial(t, second)
		secondRevision, secondToken := setRevision(t, second)
		if secondToken == firstToken {
			t.Fatal("material replacement did not select a new ServerToken")
		}
		// Before private revision binding there is no current matching binding.
		// The read must not use the old binding or open the reader.
		refuse(t, request(f.channel, endpoint), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("unbound replacement revision reached private reader")
		}
		bind(t, secondRevision, secondToken, second, generation, secondMarker)
		readback(t, secondToken, secondMarker)

		// Rotate material while a signed request is in flight between ordinary
		// selection and the lifecycle lock. The stale request must get 404 and
		// a fresh request afterwards must read the rotated revision.
		const thirdMarker = "SYNTHETIC-THIRD-BETA-READBACK"
		third := uuid.New()
		var thirdToken string
		reselected := make(chan error, 1)
		f.queries.arm("SELECT device_channel_id FROM mdm_enrolments WHERE id=$1", func(ctx context.Context) {
			reselected <- pgx.BeginFunc(ctx, fixture, func(tx pgx.Tx) error {
				if err := mdmboundary.LockDeviceChannel(ctx, tx, f.channel); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, second); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,'macOS',$4,1,1,$5,$6,$7)`,
					third, serverID, credentialRevision, seeding,
					bytes.Repeat([]byte{0x11}, 12), []byte("fixture-sealed-bytes"), bytes.Repeat([]byte{0x22}, 16)); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO mdm_beta_private_publications
 (choice_id,material_id,assignment_receipt_id) VALUES($1,$2,$3)`, choiceID, third, receiptID); err != nil {
					return err
				}
				thirdRevision := uuid.New()
				if err := tx.QueryRow(ctx, `WITH replacement AS (
 INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)
 VALUES($1,$2,jsonb_build_object('PrivateBetaMaterialToken', $3::text)) RETURNING id,server_token)
 UPDATE mdm_declarations SET current_revision_id=replacement.id FROM replacement WHERE mdm_declarations.id=$2
 RETURNING replacement.server_token`, thirdRevision, declarationID, third.String()).Scan(&thirdToken); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO mdm_beta_revision_bindings
 (revision_id,declaration_id,server_token,enrolment_id,authentication_generation,choice_id,material_id,assignment_receipt_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
					thirdRevision, declarationID, thirdToken, enrolment, generation, choiceID, third, receiptID); err != nil {
					return err
				}
				bindings.Store(declarative.PrivateBetaRevision{
					EnrolmentID: enrolment, AuthenticationGeneration: generation, SignerSHA256: sha256.Sum256(f.cert.Raw),
					Identifier: identifier, ServerToken: thirdToken, MaterialID: third,
				}, thirdMarker)
				return nil
			})
		})
		stale := request(f.channel, endpoint)
		select {
		case err := <-reselected:
			if err != nil {
				t.Fatalf("could not rotate revision while request was in flight: %v", err)
			}
		default:
			t.Fatal("revision race fixture did not reach the lifecycle lock")
		}
		refuse(t, stale, http.StatusNotFound)
		readback(t, thirdToken, thirdMarker)

		t.Run("applied-token-mismatch-logs-without-gating", func(t *testing.T) {
			var logs bytes.Buffer
			oldLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(oldLogger) })

			sendStatus := func(t *testing.T, statusBody []byte) {
				t.Helper()
				requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
					"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": statusBody,
				}, http.StatusOK)
			}

			// 1. Matching applied token: accepted (200) and emits no mismatch log.
			matching := []byte(`{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"` + identifier + `","server-token":"` + thirdToken + `","active":true,"valid":"valid"}]}},"Errors":[]}`)
			sendStatus(t, matching)
			if strings.Contains(logs.String(), "beta declaration applied token differs from issued revision") {
				t.Fatalf("matching applied token logged a mismatch: %s", logs.String())
			}

			// 2. Differing applied token: accepted (200, not a gate) and logs without secret material or tokens.
			logs.Reset()
			mismatched := []byte(`{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"` + identifier + `","server-token":"` + secondToken + `","active":true,"valid":"valid"}]}},"Errors":[]}`)
			sendStatus(t, mismatched)
			logged := logs.String()
			if !strings.Contains(logged, "beta declaration applied token differs from issued revision") {
				t.Fatalf("differing applied token did not emit mismatch warning; logs=%q", logged)
			}
			for _, forbidden := range []string{firstMarker, secondMarker, thirdMarker, firstToken, secondToken, thirdToken, identifier, first.String(), second.String(), third.String()} {
				if strings.Contains(logged, forbidden) {
					t.Fatalf("mismatch log leaked forbidden field")
				}
			}
			// Status report was genuinely persisted (not gated).
			var persisted []byte
			if err := f.pool.QueryRow(f.ctx, `SELECT value FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolment).Scan(&persisted); err != nil || !strings.Contains(string(persisted), secondToken) {
				t.Fatalf("mismatched status report was not persisted: err=%v", err)
			}

			// 3. Replaying the exact same status report does not emit a duplicate mismatch warning.
			logs.Reset()
			sendStatus(t, mismatched)
			if strings.Contains(logs.String(), "beta declaration applied token differs from issued revision") {
				t.Fatalf("replayed status report emitted duplicate mismatch warning")
			}

			// 4. Unapplied (active=false) or invalid configuration with differing token does not emit applied-mismatch warning.
			logs.Reset()
			unapplied := []byte(`{"StatusItems":{"management.declarations":{"configurations":[{"identifier":"` + identifier + `","server-token":"` + secondToken + `","active":false,"valid":"invalid"}]}},"Errors":[]}`)
			sendStatus(t, unapplied)
			if strings.Contains(logs.String(), "beta declaration applied token differs from issued revision") {
				t.Fatalf("unapplied declaration emitted applied-token mismatch warning")
			}
		})

		if _, err := fixture.Exec(f.ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, enrolment); err != nil {
			t.Fatal("cannot withdraw assignment")
		}
		before = opens.Load()
		refuse(t, request(f.channel, endpoint), http.StatusNotFound)
		if opens.Load() != before {
			t.Fatal("withdrawal read material")
		}
	})
}

func checkCurrentBetaCatalogueDelivery(t *testing.T) {
	const (
		serial     = "SYNTHETICBETA02"
		identifier = "com.example.catalogue-beta-settings"
		kind       = "com.apple.configuration.softwareupdate.settings"
		period     = "Fixture Pilot"
	)
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	fixture := f.h.MigrationPool()
	engine := declarative.NewPostgresEngine(f.pool, false).WithProtectedValueCustody(f.manager)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": serial, "ProductName": "Mac14,2", "OSVersion": "27.0",
	}, http.StatusOK)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "catalogue-private-beta"), http.StatusOK)
	var enrolment, generation uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, f.channel).Scan(&enrolment, &generation); err != nil {
		t.Fatal(err)
	}
	if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true}}); err != nil {
		t.Fatal(err)
	}
	connection := seedOwnedADEAssignmentForSerials(t, graph, time.Now().Add(time.Hour), []string{serial})
	write := func(statement string, args ...any) {
		t.Helper()
		if _, err := fixture.Exec(f.ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	write(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, enrolment)
	write(`UPDATE mdm_ade_devices SET document=document || '{"device_family":"Mac"}' WHERE server_id=$1 AND serial_number=$2`, connection.binding.ServerID, serial)
	if err := engine.Enable(f.ctx, enrolment, "catalogue beta fixture"); err != nil {
		t.Fatal(err)
	}
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["` + kind + `"]}}}},"Errors":[]}`),
	}, http.StatusOK)

	revision, err := uuid.Parse(connection.coordinates.Version)
	if err != nil {
		t.Fatal(err)
	}
	binding := betaprogramme.CatalogueBinding{ServerID: connection.binding.ServerID, CredentialRevision: revision}
	catalogue, err := betaprogramme.NewPostgresCatalogue(f.pool, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(status int, body string, want betaprogramme.CatalogueState) {
		t.Helper()
		cfg := connection.config
		cfg.Transport = ownedProviderWire(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/os-beta-enrollment/tokens" {
				return connection.config.Transport.RoundTrip(r)
			}
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		got, err := betaprogramme.RefreshCatalogue(f.ctx, connection.custody, cfg, catalogue)
		if got != want || (want == betaprogramme.CatalogueFailed && !errors.Is(err, betaprogramme.ErrCatalogueLookup)) || (want != betaprogramme.CatalogueFailed && err != nil) {
			t.Fatalf("catalogue refresh = %s, %v; want %s", got, err, want)
		}
	}
	programme := func(marker string) string {
		return fmt.Sprintf(`{"betaEnrollmentTokens":[{"os":"macOS","title":%q,"token":%q}]}`, period, marker)
	}
	const first, second = "SYNTHETIC-CATALOGUE-FIRST", "SYNTHETIC-CATALOGUE-ROTATED"
	refresh(http.StatusOK, programme(first), betaprogramme.CatalogueAvailable)
	snapshot, err := catalogue.Snapshot(f.ctx, binding)
	if err != nil || len(snapshot.Programmes) != 1 || snapshot.Programmes[0].SeedingPeriod != period {
		t.Fatal("fixture catalogue lacks the selected programme")
	}
	choice := uuid.New()
	write(`INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode)
 VALUES($1,$2,$3,$4,'owned-profile','macOS',$5,'offer')`, choice, binding.ServerID, revision, serial, period)
	bound, err := betaprogramme.OfferRevision(f.ctx, f.pool, betaprogramme.RevisionOffer{
		Candidate:   betaprogramme.Candidate{ServerID: binding.ServerID, CredentialVersion: revision, ChoiceID: choice, MaterialID: snapshot.Programmes[0].ID},
		EnrolmentID: enrolment, AuthenticationGeneration: generation, DeclarationIdentifier: identifier,
	})
	if err != nil {
		t.Fatalf("fixture choice could not be assigned: %v", err)
	}
	request := func() signedReply {
		return runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "declaration/configuration/" + identifier})
	}
	readOffer := func(marker string) string {
		t.Helper()
		reply := request()
		var got struct {
			ServerToken string
			Payload     struct {
				Beta struct {
					ProgramEnrollment string
					OfferPrograms     []struct{ Description, Token string }
					RequireProgram    *struct{}
				}
			}
		}
		if reply.status != http.StatusOK || reply.err != nil || json.Unmarshal(reply.body, &got) != nil {
			t.Fatalf("signed catalogue-backed offer did not deliver (HTTP %d)", reply.status)
		}
		beta := got.Payload.Beta
		if beta.ProgramEnrollment != "Allowed" || beta.RequireProgram != nil || len(beta.OfferPrograms) != 1 || beta.OfferPrograms[0].Description != period || beta.OfferPrograms[0].Token != marker || strings.Contains(string(reply.body), "PrivateBetaMaterialToken") {
			t.Fatal("signed catalogue-backed offer did not carry the exact voluntary policy")
		}
		return got.ServerToken
	}
	discover := func(token string) {
		t.Helper()
		get := func(path string) signedReply {
			return runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": path})
		}
		items := get("declaration-items")
		var manifest declarative.Manifest
		if items.err != nil || items.status != http.StatusOK || json.Unmarshal(items.body, &manifest) != nil || bytes.Contains(items.body, []byte(first)) || bytes.Contains(items.body, []byte(second)) || bytes.Contains(items.body, []byte(snapshot.Programmes[0].ID.String())) {
			t.Fatal("invalid or unsafe declaration metadata")
		}
		var config, activation string
		for _, item := range manifest.Declarations.Configurations {
			if item.Identifier == identifier {
				config = item.ServerToken
			}
		}
		for _, item := range manifest.Declarations.Activations {
			if item.Identifier == identifier+".activation" {
				activation = item.ServerToken
			}
		}
		if config != token || (activation == "") != (token == "") {
			t.Fatal("signed manifest did not reflect the current beta pair")
		}
		reply := get("declaration/activation/" + identifier + ".activation")
		if token == "" {
			if reply.status != http.StatusNotFound || len(reply.body) != 0 {
				t.Fatal("withdrawn activation still served")
			}
			return
		}
		var got struct {
			ServerToken string
			Payload     struct{ StandardConfigurations []string }
		}
		if reply.status != http.StatusOK || json.Unmarshal(reply.body, &got) != nil || got.ServerToken != activation || len(got.Payload.StandardConfigurations) != 1 || got.Payload.StandardConfigurations[0] != identifier {
			t.Fatal("signed activation did not reference the beta configuration")
		}
	}
	discover(bound.ServerToken)
	if readOffer(first) != bound.ServerToken {
		t.Fatal("signed offer did not match the bound revision")
	}
	refresh(http.StatusBadGateway, programme("SYNTHETIC-FAILED-OBSERVATION"), betaprogramme.CatalogueFailed)
	if readOffer(first) != bound.ServerToken {
		t.Fatal("upstream failure changed the served revision")
	}
	discover(bound.ServerToken)
	refresh(http.StatusOK, programme(second), betaprogramme.CatalogueAvailable)
	discover(readOffer(second))
	if readOffer(second) == bound.ServerToken {
		t.Fatal("rotation did not deliver a new revision")
	}
	checkRefusal := func() {
		t.Helper()
		discover("")
		if reply := request(); reply.err != nil || reply.status != http.StatusNotFound || len(reply.body) != 0 {
			t.Fatalf("ineligible or withdrawn beta offer did not return an empty 404 (HTTP %d)", reply.status)
		}
	}
	write(`UPDATE mdm_devices SET os_version='15.3' WHERE device_channel_id=$1`, f.channel)
	checkRefusal()
	write(`UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, f.channel)
	refresh(http.StatusOK, `{"betaEnrollmentTokens":[]}`, betaprogramme.CatalogueEmpty)
	checkRefusal()

	refresh(http.StatusOK, programme(second), betaprogramme.CatalogueAvailable)
	var previous string
	for _, mode := range []betaprogramme.PolicyMode{betaprogramme.Offer, betaprogramme.Require, betaprogramme.Disallow, "none"} {
		input := declarative.BetaChoice{Serial: serial, OS: "macOS", Mode: mode}
		if mode == betaprogramme.Offer || mode == betaprogramme.Require {
			input.Programme = period
		}
		// The fixture pool defaults to repeatable read. Match the Owner writer's
		// explicit isolation level, required by the ADE assignment fence.
		if err := pgx.BeginTxFunc(f.ctx, f.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			_, err := declarative.SetBetaChoiceTx(f.ctx, tx, input)
			return err
		}); err != nil {
			t.Fatalf("%s choice not committed: %v", mode, err)
		}
		get := func(endpoint string) signedReply {
			return runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": endpoint})
		}
		var listed declarative.Manifest
		reply := get("declaration-items")
		if reply.status != http.StatusOK || json.Unmarshal(reply.body, &listed) != nil || bytes.Contains(reply.body, []byte(second)) {
			t.Fatal("unsafe or missing manifest after choice")
		}
		var selected string
		for _, entry := range listed.Declarations.Configurations {
			if strings.HasPrefix(entry.Identifier, "app.brewmdm.beta.") {
				if selected != "" {
					t.Fatal("superseded policy still listed")
				}
				selected = entry.Identifier
			}
		}
		if previous != "" {
			if old := get("declaration/configuration/" + previous); old.status != http.StatusNotFound || len(old.body) != 0 {
				t.Fatal("withdrawn choice remained readable")
			}
		}
		previous = selected
		if mode == "none" {
			if selected != "" {
				t.Fatal("withdrawn choice still listed")
			}
			continue
		}
		if selected == "" || get("declaration/activation/"+selected+".activation").status != http.StatusOK {
			t.Fatal("choice or activation missing")
		}
		config := get("declaration/configuration/" + selected)
		var parsed struct {
			Payload struct {
				Beta struct {
					ProgramEnrollment string
					RequireProgram    *struct{ Token string }
					OfferPrograms     []struct{ Token string }
				}
			}
		}
		if config.status != http.StatusOK || json.Unmarshal(config.body, &parsed) != nil {
			t.Fatal("choice not delivered")
		}
		beta := parsed.Payload.Beta
		switch mode {
		case betaprogramme.Offer:
			if beta.ProgramEnrollment != "Allowed" || len(beta.OfferPrograms) != 1 || beta.OfferPrograms[0].Token != second || beta.RequireProgram != nil {
				t.Fatal("offer differed")
			}
		case betaprogramme.Require:
			if beta.ProgramEnrollment != "AlwaysOn" || beta.RequireProgram == nil || beta.RequireProgram.Token != second || len(beta.OfferPrograms) != 0 {
				t.Fatal("require differed")
			}
		case betaprogramme.Disallow:
			if beta.ProgramEnrollment != "AlwaysOff" || bytes.Contains(config.body, []byte(second)) || beta.RequireProgram != nil || len(beta.OfferPrograms) != 0 {
				t.Fatal("disallow differed")
			}
		}
	}

	// A checked-out Mac keeps its assigned choice until an Owner corrects it.
	// Only a checked-out enrolment gives it up: one that is authenticating
	// again still owns its choice.
	set := func(input declarative.BetaChoice) (choice uuid.UUID, err error) {
		err = pgx.BeginTxFunc(f.ctx, f.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			var err error
			choice, err = declarative.SetBetaChoiceTx(f.ctx, tx, input)
			return err
		})
		return choice, err
	}
	// Checking out ends the ADE epoch, so the fixture projects ADE again as the
	// bridge does when the Mac enrols.
	enrolled := func() {
		write(`UPDATE mdm_enrolments SET ade=true,enabled=true,checked_out=false,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa' WHERE id=$1`, enrolment)
	}
	leave := func(checkedOut bool) {
		write(`UPDATE mdm_enrolments SET enabled=false,checked_out=$2,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, enrolment, checkedOut)
	}
	only := func(want uuid.UUID, minimum string) {
		t.Helper()
		rows, err := fixture.Query(f.ctx, `SELECT id::text || ' ' || COALESCE(minimum_os_version,'') FROM mdm_beta_publication_choices WHERE serial_number=$1 AND active`, serial)
		if err != nil {
			t.Fatal(err)
		}
		active, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(active) != 1 || active[0] != want.String()+" "+minimum {
			t.Fatalf("active choices = %v (%v), want only %s %s", active, err, want, minimum)
		}
	}
	assigned := func(choice uuid.UUID) (count int) {
		t.Helper()
		if err := fixture.QueryRow(f.ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE d.identifier='app.brewmdm.beta.' || $1::text`, choice.String()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	require := declarative.BetaChoice{Serial: serial, OS: "macOS", Mode: betaprogramme.Require, Programme: period, MinimumOSVersion: "28.0", MinimumBuildVersion: "27A301a"}
	corrected := require
	corrected.MinimumOSVersion, corrected.MinimumBuildVersion = "28.1", "27B50"
	withdraw := declarative.BetaChoice{Serial: serial, OS: "macOS", Mode: "none"}

	stale, err := set(require)
	if err != nil {
		t.Fatalf("require with a minimum on the enrolled Mac: %v", err)
	}
	leave(false)
	if _, err := set(withdraw); !errors.Is(err, betaprogramme.ErrPolicyIneligible) {
		t.Fatalf("withdrawal while the Mac authenticates again = %v, want ineligible", err)
	}
	only(stale, "28.0")
	leave(true)
	if withdrawn, err := set(withdraw); err != nil || withdrawn != stale {
		t.Fatalf("withdraw a checked-out enrolment's choice = %s, %v; want %s", withdrawn, err, stale)
	}
	if assigned(stale) != 0 {
		t.Fatal("withdrawn choice kept its assignment")
	}
	enrolled()
	if stale, err = set(require); err != nil {
		t.Fatal(err)
	}
	leave(true)
	replacement, err := set(corrected)
	if err != nil {
		t.Fatalf("replace a checked-out enrolment's choice: %v", err)
	}
	only(replacement, "28.1")
	if assigned(stale) != 0 {
		t.Fatal("replaced choice kept its assignment")
	}
	// The next save on the enrolled Mac takes over the unassigned choice.
	enrolled()
	final, err := set(require)
	if err != nil {
		t.Fatalf("save after enrolling again: %v", err)
	}
	only(final, "28.0")
	if assigned(final) != 1 {
		t.Fatal("choice on the enrolled Mac has no assignment")
	}

	// Setup Assistant locks the credential and then the choice. A save that
	// waits for the credential must therefore not already hold the choice, or
	// the two deadlock.
	savedWithoutHoldingChoice := func(held uuid.UUID, input declarative.BetaChoice) uuid.UUID {
		t.Helper()
		holder, err := fixture.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holder.Rollback(f.ctx) }()
		if _, err := holder.Exec(f.ctx, `SELECT 1 FROM mdm_instance_credentials WHERE credential_kind='ade-token' FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		type result struct {
			choice uuid.UUID
			err    error
		}
		saved := make(chan result, 1)
		go func() {
			choice, err := set(input)
			saved <- result{choice, err}
		}()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var waiting bool
			if err := fixture.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid IN (SELECT pid FROM pg_stat_activity WHERE datname = current_database()) AND locktype='transactionid' AND NOT granted)`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the save never waited for the credential")
			}
		}
		if _, err := holder.Exec(f.ctx, `SELECT 1 FROM mdm_beta_publication_choices WHERE id=$1 FOR SHARE NOWAIT`, held); err != nil {
			t.Fatalf("the waiting save already holds the choice: %v", err)
		}
		if err := holder.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		got := <-saved
		if got.err != nil {
			t.Fatalf("save after the credential was released: %v", got.err)
		}
		return got.choice
	}
	leave(true)
	unenrolled := savedWithoutHoldingChoice(final, corrected)
	only(unenrolled, "28.1")
	enrolled()
	only(savedWithoutHoldingChoice(unenrolled, require), "28.0")
}
