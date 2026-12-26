package deviceread

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

const fleetReenrolmentSerial = "SYNTHETIC-SHARED-SERIAL"

func TestFleetReenrolmentUsesTheExactDeviceChannel(t *testing.T) {
	t.Parallel()
	local := startDeviceReadHarness(t)
	remote := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	reader, session := reenrolmentFleetReader(ctx, t, local)
	owner, sid := uuid.MustParse(session.UserID), uuid.MustParse(session.ID)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	checkinService := checkin.NewPostgresService(local.ApplicationPool(), nil)
	checkinService.RequireIssuedIdentity()
	const channel = "synthetic-device-channel"
	original, token := enrolFleetIdentity(ctx, t, local, checkinService, channel, "initial")
	before, err := reader.Enrolments(ctx, session, "", EnrolmentListActive, limits)
	if err != nil || len(before.Enrolments) != 1 || before.NextCursor != nil {
		t.Fatalf("new device not listed exactly once: rows=%d err=%v", len(before.Enrolments), err)
	}
	id := before.Enrolments[0].EnrolmentID
	requireFleetEnrolmentState(ctx, t, reader, session, id, "active")

	life, err := enrolmentlife.New(enrolmentlife.Config{
		Pool: local.ApplicationPool(), Audit: audit.NewPostgresAppender(), Custody: &onboarding.PostgresCustody{},
		Signer: noFleetProfileSigner{}, SigningChain: []*x509.Certificate{original},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := uuid.MustParse(id)
	checkRetained := seedFleetContinuity(ctx, t, local, session, target)
	checkRetained(target)
	digest, fingerprint := enrolmentlife.ReleaseDigests(uuid.NewString(), target)
	released, err := life.Release(ctx, enrolmentlife.ReleaseRequest{EnrolmentID: target, IssueRequest: enrolmentlife.IssueRequest{
		OwnerUserID: owner, SessionID: sid, IdempotencyDigest: digest, RequestFingerprint: fingerprint,
	}})
	if err != nil {
		t.Fatalf("Owner release: %v", err)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "checked-out")
	if record, err := reader.Enrolment(ctx, session, id); err != nil || len(record.History) != 1 || record.History[0].Kind != "released" || !record.History[0].At.Equal(released.ReleasedAt) {
		t.Fatalf("Owner release history=%+v err=%v, want only the release receipt, not a signed CheckOut", record.History, err)
	}
	inactive, err := reader.Enrolments(ctx, session, "", "", limits)
	if err != nil || len(inactive.Enrolments) != 0 {
		t.Fatalf("released record in default list: rows=%d err=%v", len(inactive.Enrolments), err)
	}

	// Two other device channels deliberately claim the same serial number.
	// Neither may acquire the released UUID or change its state.
	for _, distinct := range []string{"synthetic-distinct-a", "synthetic-distinct-b"} {
		enrolFleetIdentity(ctx, t, local, checkinService, distinct, distinct)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "checked-out")
	otherDevices, err := reader.Enrolments(ctx, session, "", "", limits)
	if err != nil || len(otherDevices.Enrolments) != 2 || otherDevices.NextCursor != nil {
		t.Fatalf("same-serial devices not kept separate: rows=%d err=%v", len(otherDevices.Enrolments), err)
	}
	enrolFleetIdentity(ctx, t, local, checkinService, channel, "fresh-profile")
	if err := checkinService.TokenUpdateWithCertificate(ctx, original, token); err == nil {
		t.Fatal("original identity regained the released channel")
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "active")
	active, err := reader.Enrolments(ctx, session, "", "", limits)
	if err != nil || len(active.Enrolments) != 3 || active.NextCursor != nil || !slices.ContainsFunc(active.Enrolments, func(item EnrolmentSummary) bool {
		return item.EnrolmentID == id && item.State == "active"
	}) {
		t.Fatalf("default list after return: rows=%d err=%v, want the original active record and both neighbours", len(active.Enrolments), err)
	}
	all, err := reader.Enrolments(ctx, session, "", EnrolmentListAll, limits)
	if err != nil || len(all.Enrolments) != 3 || all.NextCursor != nil {
		t.Fatalf("re-enrolment changed fleet record count: rows=%d err=%v", len(all.Enrolments), err)
	}
	for _, item := range all.Enrolments {
		if item.SerialNumber == nil || *item.SerialNumber != fleetReenrolmentSerial {
			t.Fatal("fixture no longer exercises a same-serial collision")
		}
	}
	if !slices.ContainsFunc(all.Enrolments, func(item EnrolmentSummary) bool {
		return item.EnrolmentID == id && item.State == "active"
	}) {
		t.Fatal("fleet did not restore the original record")
	}

	// An installation owns its own database. Even identical serial and UDID
	// values in a second installation must not identify a record in this one.
	remoteReader, remoteSession := reenrolmentFleetReader(ctx, t, remote)
	remoteCheckin := checkin.NewPostgresService(remote.ApplicationPool(), nil)
	remoteCheckin.RequireIssuedIdentity()
	enrolFleetIdentity(ctx, t, remote, remoteCheckin, channel, "other-installation")
	foreign, err := remoteReader.Enrolments(ctx, remoteSession, "", "", limits)
	if err != nil || len(foreign.Enrolments) != 1 || foreign.Enrolments[0].EnrolmentID == id {
		t.Fatalf("independent fleet did not keep its own record: rows=%d err=%v", len(foreign.Enrolments), err)
	}
	if _, err := reader.Enrolment(ctx, session, foreign.Enrolments[0].EnrolmentID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("local detail for foreign record: %v, want not found", err)
	}
	if _, err := reader.Enrolment(ctx, remoteSession, id); !errors.Is(err, ErrForbidden) {
		t.Fatalf("local detail with foreign session: %v, want forbidden", err)
	}

	// Read the public detail shape without depending on the new Go type, so
	// this assertion can run before the projection exists.
	detail, err := reader.Enrolment(ctx, session, id)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		History []struct {
			Kind string    `json:"kind"`
			At   time.Time `json:"at"`
		} `json:"enrolmentHistory"`
	}
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	if len(record.History) != 2 || record.History[0].Kind != "profile-replaced" || !record.History[0].At.After(released.ReleasedAt) ||
		record.History[1].Kind != "released" || !record.History[1].At.Equal(released.ReleasedAt) {
		t.Fatalf("returning device history=%+v, want the replaced profile and original release on the one record", record.History)
	}
	checkRetained(uuid.MustParse(detail.Enrolment.EnrolmentID))
	for _, other := range otherDevices.Enrolments {
		detail, err := reader.Enrolment(ctx, session, other.EnrolmentID)
		if err != nil || len(detail.History) != 0 {
			t.Fatalf("unrelated same-serial record received history: events=%d err=%v", len(detail.History), err)
		}
		checkRetained(uuid.MustParse(other.EnrolmentID))
	}
}

// Use the existing writers and readers on both sides of release, rather than
// assuming that unchanged UUIDs alone keep the four facts usable.
func seedFleetContinuity(ctx context.Context, t *testing.T, h *testdb.Harness, session auth.Session, target uuid.UUID) func(uuid.UUID) {
	t.Helper()
	pool := h.ApplicationPool()
	groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 512, ResponseBytes: 8192, NameUTF8Bytes: 96, DescriptionUTF8Bytes: 256, MaximumTargets: 10})
	digest, fingerprint := sha256.Sum256([]byte("continuity-group")), sha256.Sum256([]byte("continuity-group-request"))
	group, err := groupService.Create(ctx, groups.CreateInput{UserID: session.UserID, SessionID: session.ID, Name: "Fixture cohort", EnrolmentIDs: []string{target.String()}, IdempotencyDigest: digest[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}

	attributes := customattribute.NewService(pool)
	attribute := uuid.New()
	if _, err := attributes.Create(ctx, session, 0, []customattribute.Definition{{DefinitionID: attribute.String(), Name: "Room", ValueType: "string", AdminSet: true}}); err != nil {
		t.Fatalf("publish attribute: %v", err)
	}
	if err := attributes.SetAdminValue(ctx, session, customattribute.AdminValueChange{SubjectKind: "enrolment", DeviceID: target.String(), DefinitionID: attribute.String(), Value: json.RawMessage(`"fixture-room"`)}); err != nil {
		t.Fatalf("assign attribute: %v", err)
	}

	person := uuid.New()
	reenrolmentExec(ctx, t, h, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, person)
	identity := testdb.EnsureIdentity(ctx, t, h.MigrationPool(), person)
	const userName = "assigned@example.test"
	reenrolmentExec(ctx, t, h, `INSERT INTO scim_identities(id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
 SELECT $2,connection_id,subject,$3,user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$1`, identity, uuid.New(), userName)
	metadata, err := devicemeta.NewService(pool, devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 512, ResponseBytes: 8192, CustodianLabelUTF8Bytes: 96, NoteBodyUTF8Bytes: 256})
	if err != nil {
		t.Fatal(err)
	}
	assignment, err := metadata.SetNativeDirectoryAssignment(ctx, session, target.String(), "continuity-assignment", devicemeta.DirectoryInput{Action: devicemeta.DirectoryActionAssign, UserName: userName})
	if err != nil {
		t.Fatalf("assign device: %v", err)
	}
	asset := "Fixture asset"
	if _, err := metadata.SetNativeDetails(ctx, session, target.String(), "continuity-details", map[string]*string{"assetTag": &asset}); err != nil {
		t.Fatalf("set asset tag: %v", err)
	}

	return func(subject uuid.UUID) {
		t.Helper()
		current, err := groupService.Read(ctx, session.UserID, session.ID, group.Group.ID)
		members := []groups.MDMMember{{EnrolmentID: target.String(), Source: groups.MemberSourceMDM}}
		if err != nil || !slices.Equal(current.Revision.MDMMembers, members) {
			t.Fatalf("current MDM group members=%+v err=%v, want only the original device", current.Revision.MDMMembers, err)
		}
		view, err := metadata.ReadNativeMetadata(ctx, session, subject.String())
		if err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		value, err := configvariable.CustomAttributeForEnrolment(ctx, tx, subject, uuid.Nil, attribute)
		if err != nil {
			t.Fatal(err)
		}
		holder, tag := view.Directory.Current, view.Details.AssetTag
		if subject == target {
			if holder == nil || holder.ID != assignment.SubjectID || holder.DirectoryUserID == nil || *holder.DirectoryUserID != identity.String() ||
				tag.Value == nil || *tag.Value != asset || value != "fixture-room" {
				t.Fatalf("original device did not retain the same holder, asset tag and attribute: holder=%+v details=%+v attribute=%q", holder, tag, value)
			}
		} else if holder != nil || tag.At != nil || value != "" {
			t.Fatal("unrelated same-serial device acquired assignment, details or attribute")
		}
	}
}

func reenrolmentFleetReader(ctx context.Context, t *testing.T, h *testdb.Harness) (*Service, auth.Session) {
	t.Helper()
	owner, sid := seedDeviceReadSession(ctx, t, h)
	reader, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	return reader, auth.Session{UserID: owner.String(), ID: sid.String(), Scope: authz.GeneralSession}
}

func requireFleetEnrolmentState(ctx context.Context, t *testing.T, reader *Service, session auth.Session, id, state string) {
	t.Helper()
	detail, err := reader.Enrolment(ctx, session, id)
	if err != nil || detail.Enrolment.EnrolmentID != id || detail.Enrolment.State != state {
		t.Fatalf("exact detail state=%q err=%v, want %q", detail.Enrolment.State, err, state)
	}
}

// The fixture enters after certificate verification, as the enrolmentlife
// release test does. It never invokes a device or a certificate service.
func enrolFleetIdentity(ctx context.Context, t *testing.T, h *testdb.Harness, service *checkin.PostgresService, channel, lineage string) (*x509.Certificate, *wire.TokenUpdate) {
	t.Helper()
	cert := &x509.Certificate{Raw: []byte("synthetic-fleet-identity:" + lineage), NotAfter: time.Now().Add(time.Hour)}
	challenge, digest := sha256.Sum256([]byte("synthetic-fleet-profile:"+lineage)), sha256.Sum256(cert.Raw)
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, challenge[:])
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], cert.Raw, cert.NotAfter)
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge[:])
	device := wire.Enrollment{UDID: channel}
	if err := service.AuthenticateWithCertificate(ctx, cert, &wire.Authenticate{Enrollment: device, SerialNumber: fleetReenrolmentSerial}); err != nil {
		t.Fatalf("synthetic Authenticate: %v", err)
	}
	token := &wire.TokenUpdate{Enrollment: device, Push: wire.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, cert, token); err != nil {
		t.Fatalf("synthetic TokenUpdate: %v", err)
	}
	return cert, token
}

func reenrolmentExec(ctx context.Context, t *testing.T, h *testdb.Harness, stmt string, args ...any) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(ctx, stmt, args...); err != nil {
		t.Fatal(err)
	}
}

type noFleetProfileSigner struct{}

func (noFleetProfileSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("fleet fixture signs no profile")
}
