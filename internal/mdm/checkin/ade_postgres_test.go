package checkin

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Real signed HTTP, production static crypto and application-role SQL. Issued
// identity and RTS approval/eligibility are fixture storage preconditions, not
// CMS MachineInfo, an Owner grant, SCEP issuance or production authoring.
type ownedCheckinGraph struct {
	f         *escrowFixture
	service   *PostgresService
	transport *protocol.Transport
	server    *httptest.Server
}

func newOwnedCheckinGraph(t *testing.T) *ownedCheckinGraph {
	t.Helper()
	return newOwnedCheckinGraphWithHTTP(t, nil)
}

func newOwnedCheckinGraphWithHTTP(t *testing.T, wrap func(http.Handler) http.Handler) *ownedCheckinGraph {
	t.Helper()
	return ownedCheckinGraphOn(t, newEscrowFixture(t), wrap)
}

func ownedCheckinGraphOn(t *testing.T, f *escrowFixture, wrap func(http.Handler) http.Handler) *ownedCheckinGraph {
	t.Helper()
	credentials, err := ade.NewCredentialPreparation(f.pool, f.p.factory, f.p.instance)
	if err != nil {
		t.Fatal(err)
	}
	v, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(credentials, v)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewADEPostgresService(f.pool, core, credentials, f.p)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	// The public boundary supplies a bounded request context, as runtime does.
	handler := NewHandler(HandlerConfig{Verifier: verifier, Service: s})
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(server.Close)
	transport, cert := issuedSignerTransport(t, f.h, server)
	f.cert = cert
	f.channel = "owned-" + uuid.NewString()
	return &ownedCheckinGraph{f: f, service: s, transport: transport, server: server}
}

func TestOwnedConstructorClosedGraphBeforeIO(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f, s := graph.f, graph.service
	// Reflection performs intentional whole-value copies without copying a live
	// mutex through Go assignment; these are rejected identity/control fixtures.
	coreCopy := &adebridge.BridgeCore{}
	reflect.ValueOf(coreCopy).Elem().Set(reflect.ValueOf(s.adeCore).Elem())
	prepCopy := &ade.CredentialPreparation{}
	reflect.ValueOf(prepCopy).Elem().Set(reflect.ValueOf(s.credentials).Elem())
	escrowCopy := *s.escrow
	foreignPrep, err := ade.NewCredentialPreparation(f.pool, f.p.factory, f.p.instance)
	if err != nil {
		t.Fatal(err)
	}
	foreignCore, err := adebridge.NewBridgeCore(foreignPrep, mustOwnedVerifier(t))
	if err != nil {
		t.Fatal(err)
	}
	// No uploaded ADE token is present. A closed pool catches any accidental
	// readiness probe during constructor matching, including the valid graph.
	f.pool.Close()
	cases := []struct {
		name   string
		pool   *pgxpool.Pool
		core   *adebridge.BridgeCore
		prep   *ade.CredentialPreparation
		escrow *EscrowPreparation
	}{
		{"nil-pool", nil, s.adeCore, s.credentials, s.escrow},
		{"foreign-pool", f.h.ApplicationPool(), s.adeCore, s.credentials, s.escrow},
		{"nil-core", f.pool, nil, s.credentials, s.escrow}, {"zero-core", f.pool, &adebridge.BridgeCore{}, s.credentials, s.escrow}, {"copied-core", f.pool, coreCopy, s.credentials, s.escrow},
		{"nil-prep", f.pool, s.adeCore, nil, s.escrow}, {"zero-prep", f.pool, s.adeCore, &ade.CredentialPreparation{}, s.escrow}, {"copied-prep", f.pool, s.adeCore, prepCopy, s.escrow},
		{"foreign-prep", f.pool, s.adeCore, foreignPrep, s.escrow}, {"foreign-core", f.pool, foreignCore, s.credentials, s.escrow},
		{"nil-escrow", f.pool, s.adeCore, s.credentials, nil}, {"zero-escrow", f.pool, s.adeCore, s.credentials, &EscrowPreparation{}}, {"copied-escrow", f.pool, s.adeCore, s.credentials, &escrowCopy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := NewADEPostgresService(c.pool, c.core, c.prep, c.escrow); err == nil || got != nil {
				t.Fatal("invalid closed dependency graph accepted")
			}
		})
	}
	if got, err := NewADEPostgresService(f.pool, s.adeCore, s.credentials, s.escrow); err != nil || got == nil {
		t.Fatal("pure matching probed closed DB or required an uploaded token", err)
	}
}
func mustOwnedVerifier(t *testing.T) *machineinfo.Verifier {
	t.Helper()
	v, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOwnedEscrowSignedAllSites(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f, transport := graph.f, graph.transport
	var err error
	ctx, cancel := context.WithTimeout(f.ctx, 12*time.Second)
	defer cancel()
	requireSignedStatus(ctx, t, transport, raceAuthenticate(f.channel), 200)
	token := raceToken(t, f.channel, "owned")
	token.UnlockToken = []byte("owned-unlock")
	requireSignedStatus(ctx, t, transport, token, 200)
	var id uuid.UUID
	if err = f.pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1 AND enabled`, f.channel).Scan(&id); err != nil {
		t.Fatalf("TokenUpdate did not commit real UUID/unlock: %v", err)
	}
	var unlock []byte
	if err = f.pool.QueryRow(ctx, `SELECT ciphertext FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock'`, f.channel).Scan(&unlock); err != nil || len(unlock) == 0 {
		t.Fatalf("unlock missing: %v", err)
	}
	set := map[string]any{"MessageType": "SetBootstrapToken", "UDID": f.channel, "BootstrapToken": []byte("owned-bootstrap")}
	requireSignedStatus(ctx, t, transport, set, 200)
	reply := runSignedCheckin(ctx, transport, map[string]any{"MessageType": "GetBootstrapToken", "UDID": f.channel})
	var opened struct {
		BootstrapToken []byte `plist:"BootstrapToken"`
	}
	if reply.err != nil || reply.status != 200 || plist.Unmarshal(reply.body, &opened) != nil || !bytes.Equal(opened.BootstrapToken, []byte("owned-bootstrap")) {
		t.Fatalf("signed bootstrap did not round trip: status=%d bytes=%d err=%v", reply.status, len(reply.body), reply.err)
	}
	clear(reply.body)
	clear(opened.BootstrapToken)
	if _, err = f.h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	wifi := []byte("owned-wifi")
	plan := f.plan(t, id, wifi, true)
	reply = runSignedCheckin(ctx, transport, map[string]any{"MessageType": "ReturnToService", "UDID": f.channel})
	var result struct {
		ReturnToService struct {
			Enabled         bool
			WiFiProfileData []byte
			BootstrapToken  []byte
		}
	}
	if reply.err != nil || reply.status != 200 || plist.Unmarshal(reply.body, &result) != nil || !result.ReturnToService.Enabled || !bytes.Equal(result.ReturnToService.WiFiProfileData, wifi) || !bytes.Equal(result.ReturnToService.BootstrapToken, []byte("owned-bootstrap")) {
		t.Fatalf("RTS failed: status=%d bytes=%d err=%v", reply.status, len(reply.body), reply.err)
	}
	clear(reply.body)
	clear(result.ReturnToService.WiFiProfileData)
	clear(result.ReturnToService.BootstrapToken)
	var consumed bool
	if err = f.pool.QueryRow(ctx, `SELECT state='consumed' AND NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&consumed); err != nil || !consumed {
		t.Fatal("RTS consume/delete did not commit", err)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 || f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("nested or retained pool acquisition")
	}
}
