package enrolmentlife

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	wire "github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func TestRetirementClosesAssetConnectEscrowAndProvisionalAuthority(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx, cancel := context.WithTimeout(t.Context(), checkinlimits.MaximumOperationDuration())
	defer cancel()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	declaration, revision := uuid.New(), uuid.New()
	assetBytes := []byte("synthetic non-secret asset")
	assetDigest := sha256.Sum256(assetBytes)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'synthetic')`, []any{f.target}},
		{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'asset','com.apple.asset.data','synthetic.asset')`, []any{declaration}},
		{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload,payload_digest,server_token) VALUES($1,$2,'{}',$3,'')`, []any{revision, declaration, assetDigest[:]}},
		{`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, []any{revision, declaration}},
		{`INSERT INTO mdm_declaration_assets(declaration_id,content_type,content,content_length,content_sha256) VALUES($1,'text/plain',$2,$3,$4)`, []any{declaration, assetBytes, len(assetBytes), assetDigest[:]}},
		{`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, []any{uuid.New(), declaration, f.target}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	assets := assetdelivery.NewPostgresRepository(h.AssetPool())
	// F1's profile-fetch authority is separate from generic asset delivery.
	// Prove its enabled-channel predicate denies after real Owner retirement.
	profileID, profileDeclaration, profileRevision, assignment := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	profileBytes := []byte("synthetic immutable routed profile")
	profileDigest := sha256.Sum256(profileBytes)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, []any{f.channel, uuid.New()}},
		{`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'synthetic.routed-profile',$2,$3,$4,ARRAY['synthetic.payload'],'raw_upload')`, []any{profileID, uuid.New(), profileBytes, profileDigest[:]}},
		{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,'configuration','com.apple.configuration.legacy','synthetic.routed-profile','profile_route')`, []any{profileDeclaration}},
		{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,jsonb_build_object('ProfileURL',$3::text))`, []any{profileRevision, profileDeclaration, "https://assets.example.test/mdm/v1/profiles/" + profileID.String()}},
		{`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, []any{profileRevision, profileDeclaration}},
		{`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($1,$2,'synthetic.routed-profile',$3,true,'declarative','declarative_eligible',$4,1,'declarative_apply_pending',$5)`, []any{assignment, f.target, profileID, profileDigest[:], profileDeclaration}},
		{`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,state) SELECT $1,$2,1,'declarative_apply',$3,$4,server_token,'pending' FROM mdm_declaration_revisions WHERE id=$5`, []any{uuid.New(), assignment, profileID, profileDeclaration, profileRevision}},
		{`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, []any{uuid.New(), profileDeclaration, f.target}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	profileFetch := profiledelivery.NewPostgresRepository(h.AssetPool(), "https://assets.example.test")
	if profile, err := profileFetch.Profile(ctx, profileID, f.certificate.Raw, f.digest); err != nil || !bytes.Equal(profile.Bytes, profileBytes) {
		t.Fatalf("active routed profile=%v", err)
	}
	queue := command.NewPostgresQueue(h.ApplicationPool())
	c := retirementCheckin(ctx, t, h.ApplicationPool())
	device := wire.Enrollment{UDID: f.channel}
	set := &wire.SetBootstrapToken{Enrollment: device, MessageType: wire.MessageType{MessageType: "SetBootstrapToken"}, BootstrapToken: wire.BootstrapToken{BootstrapToken: []byte("synthetic-bootstrap")}}
	get := &wire.GetBootstrapToken{Enrollment: device, MessageType: wire.MessageType{MessageType: "GetBootstrapToken"}}
	if _, err := assets.Asset(ctx, declaration, f.certificate.Raw, f.digest); err != nil {
		t.Fatalf("active asset=%v", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, f.certificate, &device); err != nil {
		t.Fatalf("active Connect=%v", err)
	}
	if err := c.AuthorizeTokenUpdate(ctx, f.certificate, &device); err != nil {
		t.Fatalf("active provisional=%v", err)
	}
	if err := c.SetBootstrapTokenWithCertificate(ctx, f.certificate, set); err != nil {
		t.Fatal(err)
	}
	if token, err := c.GetBootstrapTokenWithCertificate(ctx, f.certificate, get); err != nil || !bytes.Equal(token, set.BootstrapToken.BootstrapToken) {
		t.Fatal("active signed escrow unavailable", err)
	}
	send := retirementEscrowHTTP(ctx, t, c, f)
	if status, body := send(set); status != http.StatusOK || len(body) != 0 {
		t.Fatalf("active signed HTTP bootstrap write status=%d bytes=%d", status, len(body))
	}
	status, body := send(get)
	var delivered wire.BootstrapToken
	if err := plist.Unmarshal(body, &delivered); status != http.StatusOK || err != nil || !bytes.Equal(delivered.BootstrapToken, set.BootstrapToken.BootstrapToken) {
		t.Fatalf("active signed HTTP bootstrap read status=%d err=%v", status, err)
	}
	t.Log("active direct and detached-CMS HTTP bootstrap round trips succeeded through configured certificate dispatch")
	var archivedBefore []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(e) FROM mdm_device_escrow e WHERE device_channel_id=$1 AND token_kind='bootstrap'`, f.channel).Scan(&archivedBefore); err != nil {
		t.Fatal(err)
	}
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	if _, err := service.Retire(ctx, RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.Asset(ctx, declaration, f.certificate.Raw, f.digest); !errors.Is(err, assetdelivery.ErrRefused) {
		t.Fatalf("retired asset=%v", err)
	}
	if _, err := profileFetch.Profile(ctx, profileID, f.certificate.Raw, f.digest); !errors.Is(err, profiledelivery.ErrRefused) {
		t.Fatalf("retired routed profile=%v", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, f.certificate, &device); !errors.Is(err, command.ErrUnauthenticated) {
		t.Fatalf("retired Connect=%v", err)
	}
	if err := c.AuthorizeTokenUpdate(ctx, f.certificate, &device); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("retired provisional=%v", err)
	}
	if err := c.SetBootstrapTokenWithCertificate(ctx, f.certificate, set); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("retired escrow write=%v", err)
	}
	// Current signed reads authenticate the retired channel: unlike the closed
	// legacy API's former empty success, this must be a refusal with nil plaintext.
	if token, err := c.GetBootstrapTokenWithCertificate(ctx, f.certificate, get); !errors.Is(err, checkin.ErrUnauthenticated) || token != nil {
		t.Fatal("retired signed escrow read did not refuse without plaintext", err)
	}
	for _, message := range []any{set, get} {
		if status, body := send(message); status != http.StatusBadRequest || len(body) != 0 {
			t.Fatalf("retired signed HTTP bootstrap status=%d bytes=%d", status, len(body))
		}
	}
	t.Log("retired direct signed write/read denied; signed HTTP write/read empty 400")
	if err := enrol.NewPostgresIdentityStore(h.ApplicationPool()).AuthorizeIssuedCertificate(ctx, f.sibling); !errors.Is(err, enrol.ErrIdentityRefused) {
		t.Fatalf("unbound sibling authorization=%v", err)
	}
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: f.target, UUID: uuid.NewString(), RequestType: "DeviceInformation", Raw: []byte("synthetic command"), ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, command.ErrUnauthenticated) {
		t.Fatalf("retired enqueue=%v", err)
	}
	if _, err := queue.ReportAndNext(ctx, f.target, command.Result{Status: "Idle"}); !errors.Is(err, command.ErrUnauthenticated) {
		t.Fatalf("retired command poll=%v", err)
	}
	var escrows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_escrow`).Scan(&escrows); err != nil || escrows != 1 {
		t.Fatal("retirement erased archived escrow")
	}
	var archivedAfter []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(e) FROM mdm_device_escrow e WHERE device_channel_id=$1 AND token_kind='bootstrap'`, f.channel).Scan(&archivedAfter); err != nil || !bytes.Equal(archivedBefore, archivedAfter) {
		t.Fatal("retired signed refusals changed archived escrow", err)
	}
	for _, table := range []string{"mdm_retired_device_channels", "mdm_retired_profile_lineages", "mdm_issued_profile_identities"} {
		var count int
		if err := h.AssetPool().QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if _, err := h.AssetPool().Exec(ctx, `DELETE FROM `+table); err == nil {
			t.Fatalf("asset role mutated %s", table)
		}
	}
	// A legitimate fresh issuance is usable for another channel. Once bound
	// there it cannot restore the retired physical channel. An unbound identity
	// from a lineage no retirement covers does reinstate it (#2941), and the
	// identities the retirement named stay refused.
	issuer, _ := issuanceService(t, h)
	freshIssued := func(serial int64) *x509.Certificate {
		t.Helper()
		owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), nil)
		issued, err := issuer.Issue(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(issued.Profile)
		cms, err := pkcs7.Parse(issued.Profile)
		if err != nil {
			t.Fatal(err)
		}
		var profile map[string]any
		if err = plist.Unmarshal(cms.Content, &profile); err != nil {
			t.Fatal(err)
		}
		var challenge string
		for _, item := range profile["PayloadContent"].([]any) {
			payload := item.(map[string]any)
			if payload["PayloadType"] == "com.apple.security.scep" {
				challenge = payload["PayloadContent"].(map[string]any)["Challenge"].(string)
			}
		}
		identity, _ := retirementIdentity(t, serial)
		if accepted, err := enrol.NewPostgresIdentityStore(h.ApplicationPool()).ConsumeAndRecord(ctx, challenge, identity); err != nil || !accepted {
			t.Fatalf("new issuance identity=%t %v", accepted, err)
		}
		return identity
	}
	freshIdentity := freshIssued(3)
	if err := c.AuthenticateWithCertificate(ctx, freshIdentity, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "unrelated-active-channel"}}); err != nil {
		t.Fatalf("fresh unrelated channel refused=%v", err)
	}
	if err := c.AuthenticateWithCertificate(ctx, freshIdentity, &wire.Authenticate{Enrollment: device}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("an identity bound to another channel restored the retired channel=%v", err)
	}
	if err := c.AuthenticateWithCertificate(ctx, freshIssued(4), &wire.Authenticate{Enrollment: device}); err != nil {
		t.Fatalf("an unbound fresh identity did not reinstate the retired channel=%v", err)
	}
	if err := c.AuthenticateWithCertificate(ctx, f.certificate, &wire.Authenticate{Enrollment: device}); err == nil {
		t.Fatal("a retired identity authenticated after reinstatement")
	}
}
