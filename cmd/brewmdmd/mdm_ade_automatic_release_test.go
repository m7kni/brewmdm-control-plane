package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

// The mdm.ade.automaticRelease runtime setting reaches the check-in service
// newMDMRuntime composes: an ADE Mac's awaiting-configuration TokenUpdate
// through the mounted production route records the Setup Assistant state and,
// with the setting saved off, queues no DeviceConfigured (by default, on, it
// queues one). The setting is read at the TokenUpdate, after composition.
func TestMDMRuntimeAppliesADEAutomaticRelease(t *testing.T) {
	for _, tc := range []struct {
		name     string
		disabled bool
		assigned bool
		queued   int
	}{
		{"held for the owner release", true, false, 0},
		{"automatic release", false, false, 1},
		{"held for an assigned profile", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			harness := startFragmentSchemaHarness(t)
			poolConfig := harness.ApplicationPool().Config().Copy()
			poolConfig.MaxConns = 2
			pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			keyCustody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x43}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			var instanceID string
			if err := pool.QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
				t.Fatal(err)
			}
			custody, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(pool), keyCustody, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if err := custody.Prepare(ctx); err != nil {
				t.Fatal(err)
			}
			factory, err := brewcrypto.NewTxCipherFactory(instanceID, keyCustody)
			if err != nil {
				t.Fatal(err)
			}
			directory := filepath.Join(t.TempDir(), "hierarchy")
			if err := enrol.BootstrapHierarchy(directory); err != nil {
				t.Fatal(err)
			}
			process := config.Config{MDM: &config.MDMConfig{SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1"}}
			preparation, err := newMDMPreparations(process, pool, factory)
			if err != nil {
				t.Fatal(err)
			}
			routes, err := newMDMRuntime(process, pool, custody, preparation.core, preparation.credentials, preparation.escrow, preparation.verifier, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.disabled {
				saveRuntimeSetting(ctx, t, harness.ApplicationPool(), "mdm.ade.automaticRelease", "false")
			}
			router := chi.NewRouter()
			if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(router)
			defer server.Close()
			response, err := http.Get(server.URL + "/mdm/v1/scep?operation=GetCACert")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || response.StatusCode != 200 {
				t.Fatalf("GetCACert status=%d error=%v", response.StatusCode, err)
			}
			chain, err := pkcs7.Parse(raw)
			if err != nil || len(chain.Certificates) != 2 {
				t.Fatalf("GetCACert chain error=%v", err)
			}
			var issuer *x509.Certificate
			for _, cert := range chain.Certificates {
				if cert.CheckSignatureFrom(cert) != nil {
					issuer = cert
				}
			}
			if issuer == nil {
				t.Fatal("issuer absent")
			}
			// An issued device identity: a SCEP challenge from the mounted
			// runtime's own authority, redeemed over the mounted SCEP route.
			identities := enrol.NewPostgresIdentityStore(pool)
			authority := routes.SCEP.(*mdmSCEPHandler).authority
			issuance, err := identities.NewProfileIssuance(ctx, 7167)
			if err != nil {
				t.Fatal(err)
			}
			profile, err := enrol.Generate(ctx, enrol.Config{
				Variant:         enrol.VariantOTAMacOS,
				CheckInURL:      &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/checkin"},
				ServerURL:       &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/connect"},
				SCEPURL:         &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/scep"},
				PushCertificate: &x509.Certificate{Subject: pkix.Name{Names: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.test"}}}},
				Issuance:        issuance, Identifier: "app.brewmdm.enrollment", ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString(),
			}, mdmEnrollmentSigner{authority})
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				PayloadContent []struct {
					PayloadType    string
					PayloadContent struct{ Challenge string }
				}
			}
			if err := plist.Unmarshal(profile.Payload, &document); err != nil {
				t.Fatal(err)
			}
			challenge := ""
			for _, payload := range document.PayloadContent {
				if payload.PayloadType == "com.apple.security.scep" {
					challenge = payload.PayloadContent.Challenge
				}
			}
			if challenge == "" {
				t.Fatal("generated profile has no SCEP challenge")
			}
			deviceKey, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ade-device"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &deviceKey.PublicKey, deviceKey)
			if err != nil {
				t.Fatal(err)
			}
			selfSigned, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: template.Subject}, ChallengePassword: challenge}, deviceKey)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			request, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{issuer}, SignerCert: selfSigned, SignerKey: deviceKey})
			if err != nil {
				t.Fatal(err)
			}
			scepResponse, err := http.Post(server.URL+"/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(request.Raw))
			if err != nil {
				t.Fatal(err)
			}
			raw, err = io.ReadAll(scepResponse.Body)
			_ = scepResponse.Body.Close()
			if err != nil || scepResponse.StatusCode != 200 {
				t.Fatalf("SCEP issuance status=%d error=%v", scepResponse.StatusCode, err)
			}
			reply, err := scep.ParsePKIMessage(raw, scep.WithCACerts(chain.Certificates))
			if err != nil {
				t.Fatal(err)
			}
			if err := reply.DecryptPKIEnvelope(selfSigned, deviceKey); err != nil || reply.Certificate == nil {
				t.Fatalf("SCEP certificate suppressed: %v", err)
			}
			transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
				return reply.Certificate, deviceKey, nil
			}), protocol.WithMDMURLs(server.URL+"/mdm/v1/connect", server.URL+"/mdm/v1/checkin"))
			send := func(message any) {
				t.Helper()
				body, err := plist.Marshal(message)
				if err != nil {
					t.Fatal(err)
				}
				checkin, err := transport.DoCheckIn(ctx, bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, checkin.Body)
				_ = checkin.Body.Close()
				if checkin.StatusCode != 200 {
					t.Fatalf("check-in status=%d", checkin.StatusCode)
				}
			}
			const topic = "com.apple.mgmt.test"
			send(map[string]any{"MessageType": "Authenticate", "UDID": "ade-device", "Topic": topic})
			send(map[string]any{"MessageType": "TokenUpdate", "UDID": "ade-device", "Topic": topic, "PushMagic": "generated-test-push", "Token": []byte{1, 2, 3}})
			// ADE activation needs the bridge; the producer reads only the
			// enrolment row, so mark it as the ADE activation would.
			var enrolment uuid.UUID
			if err := harness.MigrationPool().QueryRow(ctx, "UPDATE mdm_enrolments SET ade=true WHERE device_channel_id='ade-device' AND enabled RETURNING id").Scan(&enrolment); err != nil {
				t.Fatal(err)
			}
			// Profile layering ships on with MDM (#1566), so the release also
			// waits for the layer composer's first evaluation of the enrolment;
			// record it as the composer would.
			if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_layer_device_state(enrolment_id,dirty_seq,evaluated_seq) VALUES($1,1,1)`, enrolment); err != nil {
				t.Fatal(err)
			}
			assignment := uuid.New()
			if tc.assigned {
				profile := uuid.New()
				digest := bytes.Repeat([]byte{0x51}, 32)
				if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.runtime.hold',$2,$3,$4,ARRAY['com.apple.test'],'raw_upload')`, profile, uuid.New(), []byte("profile"), digest); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.runtime.hold',$3,true,'imperative','imperative_below_product_floor',$4,1,'imperative_install_pending')`, assignment, enrolment, profile, digest); err != nil {
					t.Fatal(err)
				}
			}
			send(map[string]any{"MessageType": "TokenUpdate", "UDID": "ade-device", "Topic": topic, "PushMagic": "generated-test-push", "Token": []byte{1, 2, 3}, "AwaitingConfiguration": true})
			var awaiting bool
			if err := harness.ApplicationPool().QueryRow(ctx, "SELECT awaiting_configuration FROM mdm_setup_assistant_states WHERE enrolment_id=$1", enrolment).Scan(&awaiting); err != nil || !awaiting {
				t.Fatalf("Setup Assistant state awaiting=%v err=%v, want the awaiting report recorded", awaiting, err)
			}
			var queued int
			if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceConfigured'", enrolment).Scan(&queued); err != nil || queued != tc.queued {
				t.Fatalf("DeviceConfigured queued=%d err=%v, want %d", queued, err, tc.queued)
			}
			if tc.assigned {
				// The mounted Connect route runs the release guard: the Idle
				// poll after the profile settles is answered with the release.
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET transition_state='effective' WHERE id=$1`, assignment); err != nil {
					t.Fatal(err)
				}
				idle, err := plist.Marshal(map[string]any{"UDID": "ade-device", "Status": "Idle"})
				if err != nil {
					t.Fatal(err)
				}
				reply, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(idle))
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, reply.Body)
				_ = reply.Body.Close()
				if reply.StatusCode != 200 {
					t.Fatalf("Idle poll status=%d", reply.StatusCode)
				}
				// Earlier setup commands keep their queue positions, so the
				// reply may be one of them: the queue row is the proof.
				if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceConfigured'", enrolment).Scan(&queued); err != nil || queued != 1 {
					t.Fatalf("after the settled Idle poll DeviceConfigured queued=%d err=%v, want 1", queued, err)
				}
			}
		})
	}
}

// The held-release sweep runs on the profile reconcile tick. It is always
// composed with MDM and releases nothing while the mdm.ade.automaticRelease
// runtime setting is off, which it reads on every pass.
func TestMDMProfileRoutingRuntimeComposesHeldReleaseSweep(t *testing.T) {
	t.Parallel()
	harness := startFragmentSchemaHarness(t)
	runner, err := newMDMProfileRoutingRuntime(config.Config{MDM: &config.MDMConfig{}}, harness.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	periodic, ok := runner.(periodicMDMProfileRoutingRunner)
	if !ok {
		t.Fatalf("runner = %T", runner)
	}
	reconciler, ok := periodic.store.(adeReleaseReconciler)
	if !ok {
		t.Fatalf("reconciler = %T", periodic.store)
	}
	if reconciler.sweeper == nil {
		t.Fatal("held-release sweeper not composed")
	}
	source := adeAutomaticReleaseSource(runtimeSettingsSource(harness.ApplicationPool()))
	if !source(t.Context()) {
		t.Fatal("automatic release is not on by default")
	}
	saveRuntimeSetting(t.Context(), t, harness.ApplicationPool(), "mdm.ade.automaticRelease", "false")
	if source(t.Context()) {
		t.Fatal("the sweep's source did not read the saved setting")
	}
}
