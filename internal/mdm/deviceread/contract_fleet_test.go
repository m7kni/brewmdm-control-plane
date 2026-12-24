package deviceread_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

func (c *contract) refuse(subject uuid.UUID, kind audit.MDMRebindSubjectKind, at time.Time) {
	c.t.Helper()
	entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), subject, kind, sha256.Sum256([]byte(at.String())), at)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := pgx.BeginFunc(c.t.Context(), c.h.ApplicationPool(), func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(c.t.Context(), tx, entry)
	}); err != nil {
		c.t.Fatal(err)
	}
}

// Source: docs/api/reference/mdm.md, GET /api/v1/mdm/enrolment-rebind-refusals.
func TestContractRebindRefusals(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	held, retired, quiet := c.device(deviceSpec{}), c.device(deviceSpec{}), c.device(deviceSpec{})
	c.correlate(held, "verified")
	now := time.Now().UTC().Truncate(time.Second)
	c.refuse(held.id, audit.MDMRebindSubjectEnrolment, now.Add(-3*time.Hour))
	c.refuse(held.id, audit.MDMRebindSubjectEnrolment, now.Add(-time.Hour))
	c.refuse(retired.id, audit.MDMRebindSubjectEnrolment, now.Add(-2*time.Hour))
	c.retire(retired)
	// Before its first TokenUpdate a channel has no enrolment. The subject is
	// the name-based UUID the check-in audit writes.
	waiting := "channel-" + uuid.NewString()
	c.exec("INSERT INTO mdm_devices (device_channel_id) VALUES ($1)", waiting)
	subject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+waiting))
	c.refuse(subject, audit.MDMRebindSubjectDeviceChannel, now.Add(-4*time.Hour))

	c.limits.PageItems = 1
	refusals := map[string]deviceread.EnrolmentRebindRefusal{}
	pages, empty := 0, 0
	for cursor := ""; pages < 10; {
		page, err := c.service.RebindRefusals(t.Context(), c.owner, cursor, c.limits)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if len(page.Refusals) == 0 {
			empty++
		}
		for _, refusal := range page.Refusals {
			if _, found := refusals[refusal.SubjectID]; found {
				t.Errorf("subject %s is listed twice", refusal.SubjectID)
			}
			refusals[refusal.SubjectID] = refusal
		}
		encoded, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		if found := containsAny(string(encoded), held.channel, retired.channel, quiet.channel, waiting); found != "" {
			t.Errorf("page shows the channel name %s", found)
		}
		if page.NextCursor == nil {
			break
		}
		if cursor = *page.NextCursor; !deviceread.ValidRebindRefusalCursor(cursor) {
			t.Fatalf("cursor %q is not one the read accepts", cursor)
		}
	}
	if len(refusals) != 3 || pages < 4 || empty == 0 {
		t.Fatalf("%d refusals over %d pages (%d empty), want 3 over one page for each of 4 channels", len(refusals), pages, empty)
	}
	got := refusals[held.id.String()]
	if got.SubjectKind != "enrolment" || got.Reason != "foreign-lineage-held-channel" || !got.LastRefusedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("held refusal = %+v, want the latest", got)
	}
	wantValue(t, "held enrolment", got.EnrolmentID, held.id.String())
	if got.ChannelHold == nil {
		t.Error("the held channel has no current hold state")
	}
	if got := refusals[retired.id.String()]; got.ChannelHold != nil || got.LastRefusedAt.IsZero() {
		t.Errorf("retired refusal = %+v, want no channel hold", got)
	}
	got = refusals[subject.String()]
	if got.SubjectKind != "device-channel" {
		t.Errorf("waiting refusal = %+v", got)
	}
	wantNull(t, "enrolment before the first TokenUpdate", got.EnrolmentID)

	for _, cursor := range []string{held.channel, held.id.String(), "AA"} {
		_, err := c.service.RebindRefusals(t.Context(), c.owner, cursor, c.limits)
		wantError(t, "cursor "+cursor, err, deviceread.ErrInvalidInput)
	}
}

// declarativeDevice is one Mac speaking Apple's declarative protocol.
type declarativeDevice struct {
	device
	c      *contract
	engine *declarative.PostgresEngine
	signer []byte
}

func (c *contract) declarativeDevice(engine *declarative.PostgresEngine, d device) *declarativeDevice {
	c.t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	signer, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		c.t.Fatal(err)
	}
	digest := sha256.Sum256(signer)
	c.exec("INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256) VALUES ($1, $2)", d.channel, digest[:])
	if err := engine.Enable(c.t.Context(), d.id, c.owner.UserID); err != nil {
		c.t.Fatal(err)
	}
	return &declarativeDevice{device: d, c: c, engine: engine, signer: signer}
}

func (d *declarativeDevice) serve(endpoint, data string) []byte {
	d.c.t.Helper()
	response, err := d.engine.Serve(d.c.t.Context(), declarative.Request{SignerCertificateDER: d.signer, EnrolmentID: d.id, Channel: mdm.EnrolmentChannel{NormalisedID: d.channel, DeviceChannelID: d.channel, Type: "device"}, Endpoint: endpoint, Data: []byte(data)})
	if err != nil {
		d.c.t.Fatalf("%s: %v", endpoint, err)
	}
	return response.Body
}

// Source: docs/api/reference/mdm.md, GET /api/v1/mdm/declaration-drift, and
// issue #441, AC1. The four words are defined in the published API schema
// (internal/httpapi/mdm_declaration_drift_openapi.go). The device's side is Apple's (Apple schema,
// declarative/protocol and declarative/status/management.declarations.yaml):
// it reports each declaration with its server token, active and valid.
func TestContractDeclarationDrift(t *testing.T) {
	t.Parallel()
	c := newContract(t)
	engine := declarative.NewPostgresEngine(c.h.ApplicationPool(), true).WithStatusSubscriptionsEnabled(true)
	operator := declarative.NewOperatorService(c.h.ApplicationPool(), audit.NewPostgresAppender(), true).WithStatusSubscriptionsEnabled(true)
	assigned := c.declarativeDevice(engine, c.device(deviceSpec{id: enrolmentID(2), supervised: true}))
	bare := c.device(deviceSpec{id: enrolmentID(1)})
	c.device(iPhone("27.0", true))
	c.disable(c.device(deviceSpec{}))
	c.retire(c.device(deviceSpec{}))
	c.exec("INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ('person', $1)", bare.channel)
	user := uuid.MustParse(enrolmentID(3))
	c.exec("INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, $2||':person', $2, 'person', 'user', 'com.example.mdm', 'magic', 'aa', true, 1)", user, bare.channel)

	page := func(after uuid.UUID, items uint64) (page deviceread.MacOSDriftVerdictPage) {
		t.Helper()
		c.read(func(ctx context.Context, tx pgx.Tx) (err error) {
			page, err = deviceread.ReadMacOSDriftVerdicts(ctx, tx, after, items)
			return err
		})
		return page
	}
	verdict := func(want string) deviceread.MacOSDriftVerdict {
		t.Helper()
		for _, item := range page(uuid.Nil, 10).Items {
			if item.EnrolmentID == assigned.id.String() {
				if item.Verdict != want {
					t.Errorf("verdict = %+v, want %s", item, want)
				}
				return item
			}
		}
		t.Fatal("the Mac has no verdict")
		return deviceread.MacOSDriftVerdict{}
	}
	assigned.serve("status", `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.passcode.settings"],"management":["com.apple.management.organization-info"]},"status-items":["device.operating-system.version"]}}}},"Errors":[]}`)
	const identifier = "com.example.organisation"
	if _, err := operator.Save(t.Context(), c.owner, declarative.OperatorSaveRequest{DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: identifier, Payload: []byte(`{"Name":"Example"}`), EnrolmentIDs: []string{assigned.id.String()}}, "contract-drift-save"); err != nil {
		t.Fatal(err)
	}

	all := page(uuid.Nil, 10)
	if len(all.Items) != 3 || all.NextCursor != nil {
		t.Fatalf("verdicts = %+v, want the two active Macs and one user channel", all)
	}
	for i, want := range []struct{ id, channel string }{{enrolmentID(1), "device"}, {enrolmentID(2), "device"}, {enrolmentID(3), "user"}} {
		if got := all.Items[i]; got.EnrolmentID != want.id || got.Channel != want.channel {
			t.Errorf("verdict %d = %+v, want %+v", i, got, want)
		}
	}
	if got := all.Items[0]; got.Verdict != deviceread.DriftVerdictNotTargeted || got.AssignedCount != 0 || got.LastReportAt != nil {
		t.Errorf("Mac with nothing assigned = %+v, want not targeted", got)
	}
	first := page(uuid.Nil, 2)
	wantValue(t, "cursor", first.NextCursor, enrolmentID(2))
	if rest := page(uuid.MustParse(enrolmentID(2)), 2); len(first.Items) != 2 || len(rest.Items) != 1 || rest.Items[0].EnrolmentID != enrolmentID(3) || rest.NextCursor != nil {
		t.Errorf("pages of two = %+v then %+v", first, rest)
	}

	if got := verdict(deviceread.DriftVerdictUnreported); got.AssignedCount != 1 {
		t.Errorf("assigned declarations = %d, want 1", got.AssignedCount)
	}
	type item struct{ Identifier, ServerToken string }
	report := func(change func(class string, item item) string) {
		t.Helper()
		var manifest struct {
			Declarations map[string][]item
		}
		if err := json.Unmarshal(assigned.serve("declaration-items", ""), &manifest); err != nil {
			t.Fatal(err)
		}
		reported := map[string]string{"Activations": "activations", "Configurations": "configurations", "Assets": "assets", "Management": "management"}
		body := ""
		for class, name := range reported {
			rows := ""
			for _, declaration := range manifest.Declarations[class] {
				if rows != "" {
					rows += ","
				}
				rows += fmt.Sprintf(`{"identifier":%q,"active":true,"valid":"valid","server-token":%q}`, declaration.Identifier, change(class, declaration))
			}
			if body != "" {
				body += ","
			}
			body += fmt.Sprintf(`%q:[%s]`, name, rows)
		}
		assigned.serve("status", `{"FullReport":true,"StatusItems":{"management":{"declarations":{`+body+`}}},"Errors":[]}`)
	}
	report(func(_ string, item item) string { return item.ServerToken })
	if got := verdict(deviceread.DriftVerdictInSync); got.LastReportAt == nil {
		t.Error("a Mac that reported has no report time")
	}
	report(func(class string, item item) string {
		if class == "Management" {
			return "an-earlier-revision"
		}
		return item.ServerToken
	})
	verdict(deviceread.DriftVerdictDrifting)
}
