package layercompose

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// This diagnostic pins FV r2.1 section 3.2's document-stable profile UUID at the
// real Q4 authoring/composition boundary. No selected evaluation is fabricated.
func TestFileVaultDocumentStableProfileUUIDRevisionReachesProductionComposer(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(h.ApplicationPool(), validator, nil)
	owner := layerSession(t, h, "owner")
	// Start with no epoch: the real editor -> UpsertProfile -> Q4 adapter
	// must commit the sealed key, Owner audit and first document together.
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x31}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := filevault.NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := profiles.NewService(delivery, validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(authoring)
	service.SetFileVaultEscrowKeys(keys)
	first, err := service.SaveFileVaultEditor(ctx, owner, profiles.FileVaultEditorSaveRequest{
		EnrolmentID: enrolment.String(), DisplayName: "FileVault revision", ProfileIdentifier: "com.example.filevault-revision",
		Payload: []byte(`{"mode":"escrow_only","location":"IT"}`),
	}, "filevault-composer-revision-1")
	if err != nil {
		t.Fatal(err)
	}
	var certificate []byte
	var keyCount, auditCount int
	var auditActor uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT certificate_der,(SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created'),(SELECT actor_user_id FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created') FROM mdm_filevault_escrow_keys WHERE state='active'`).Scan(&certificate, &keyCount, &auditCount, &auditActor); err != nil {
		t.Fatal(err)
	}
	if keyCount != 1 || auditCount != 1 || auditActor.String() != owner.UserID || first.Document.EscrowEpoch != 1 {
		t.Fatalf("Q4 first save keys=%d audits=%d epoch=%d actor matches=%t", keyCount, auditCount, first.Document.EscrowEpoch, auditActor.String() == owner.UserID)
	}
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var generation int64
	var status string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation,status FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&generation, &status); err != nil || generation != 1 || status != "selected" {
		t.Fatalf("first FileVault revision not selected: generation=%d status=%s err=%v", generation, status, err)
	}
	var initialID uuid.UUID
	var initialUUID string
	var initialRaw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.id,p.profile_uuid::text,p.raw_profile FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id WHERE u.enrolment_id=$1`, enrolment).Scan(&initialID, &initialUUID, &initialRaw); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, first.Document.ProfileID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("<string>IT</string>"), []byte("<string>Desk</string>"), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("fixture did not change Location")
	}
	// The real Q4 writer persists the next claim; this fixture callback records
	// its exact immutable document revision and public certificate role, as now
	// required by source discovery. This is still not full editor-save proof.
	finish := func(tx pgx.Tx, next profiles.Delivery, _ bool) error {
		var certificateKey uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM mdm_filevault_escrow_keys WHERE certificate_der=$1`, certificate).Scan(&certificateKey); err != nil {
			return err
		}
		revision := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"Desk"}','filevault')`, revision, first.Document.ID, next.ProfileID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_profile_document_payloads(document_id,revision_id,payload_role,payload_uuid,escrow_key_id) VALUES($1,$2,'filevault.escrow-certificate',$3,$4)`, first.Document.ID, revision, first.Document.CertificateUUID, certificateKey)
		return err
	}
	if _, err := authoring.UpsertProfile(ctx, owner, enrolment.String(), changed, "editor_filevault", "filevault-composer-revision-2", first.Document.ID, finish); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation,status FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&generation, &status); err != nil {
		t.Fatal(err)
	}
	if generation != 2 || status != "selected" {
		t.Fatalf("document-stable FileVault profile UUID prevented revision delivery: generation=%d status=%s", generation, status)
	}
	var changedID uuid.UUID
	var changedUUID string
	var changedRaw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.id,p.profile_uuid::text,p.raw_profile FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id WHERE u.enrolment_id=$1`, enrolment).Scan(&changedID, &changedUUID, &changedRaw); err != nil {
		t.Fatal(err)
	}
	if changedID == initialID || changedUUID == initialUUID || bytes.Equal(initialRaw, changedRaw) || changedUUID == first.Document.ProfileUUID {
		t.Fatal("Location revision did not separate source and delivered identities")
	}
	for _, nested := range []string{first.Document.EscrowUUID, first.Document.CertificateUUID} {
		if !bytes.Contains(initialRaw, []byte(nested)) || !bytes.Contains(changedRaw, []byte(nested)) {
			t.Fatal("Location revision changed nested payload identity")
		}
	}
}

// Exercise both real save adapters, including a wait after InstallFirst has
// returned: the whole first save must roll back, not just its document.
func TestFileVaultFirstSaveAuthorityAcrossTransactionWaits(t *testing.T) {
	t.Parallel()
	for _, adapter := range []string{"direct", "Q4"} {
		for _, wait := range []string{"escrow", "document"} {
			t.Run(adapter+"/"+wait, func(t *testing.T) {
				h := layerHarness(t)
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				enrolment := layerEnrolment(t, h)
				if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
					t.Fatal(err)
				}
				validator, err := profiles.NewValidator(1 << 20)
				if err != nil {
					t.Fatal(err)
				}
				owner := layerSession(t, h, "owner")
				competitor := layerSession(t, h, "owner")
				var instance string
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
					t.Fatal(err)
				}
				wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x32}, 32)})
				if err != nil {
					t.Fatal(err)
				}
				manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys, err := filevault.NewEscrowKeyService(manager)
				if err != nil {
					t.Fatal(err)
				}
				prepared, err := keys.PrepareFirst(ctx)
				if err != nil {
					t.Fatal(err)
				}
				service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
				if err != nil {
					t.Fatal(err)
				}
				service.SetFileVaultEscrowKeys(keys)
				if adapter == "Q4" {
					service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), validator, nil))
				}
				blockerPool := h.ApplicationPool()
				if wait == "document" {
					blockerPool = h.MigrationPool()
				}
				blocker, err := blockerPool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = blocker.Rollback(ctx) }()
				if wait == "escrow" {
					if installed, err := keys.InstallFirst(ctx, blocker, prepared, uuid.MustParse(competitor.UserID), uuid.MustParse(competitor.ID)); err != nil || !installed {
						t.Fatalf("competing first save: installed=%t err=%v", installed, err)
					}
				} else if _, err := blocker.Exec(ctx, `LOCK TABLE mdm_profile_document_revisions IN SHARE MODE`); err != nil {
					t.Fatal(err)
				}
				var boundary time.Time
				if err := h.MigrationPool().QueryRow(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-$2::interval+interval '4 seconds' WHERE id=$1 RETURNING fresh_at+$2::interval`, owner.ID, authz.FreshnessWindow.String()).Scan(&boundary); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() {
					_, err := service.SaveFileVaultEditor(ctx, owner, profiles.FileVaultEditorSaveRequest{
						EnrolmentID: enrolment.String(), DisplayName: "FileVault wait", ProfileIdentifier: "com.example.filevault-wait",
						Payload: []byte(`{"mode":"escrow_only","location":"IT"}`),
					}, "filevault-authority-wait-first-save")
					done <- err
				}()
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				observedWait := false
				for {
					var blocked, crossed bool
					if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1::int=ANY(pg_blocking_pids(pid))),clock_timestamp()>=$2::timestamptz`, blocker.Conn().PgConn().PID(), boundary).Scan(&blocked, &crossed); err != nil {
						t.Fatal(err)
					}
					if blocked && !crossed {
						observedWait = true
					}
					if crossed {
						if !observedWait || !blocked {
							t.Fatal("save was not blocked across the database authority boundary")
						}
						break
					}
					select {
					case err := <-done:
						t.Fatalf("save returned before the observed wait: %v", err)
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-ticker.C:
					}
				}
				if err := blocker.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					if !errors.Is(err, profiles.ErrForbidden) {
						t.Errorf("stale save returned %v, want forbidden", err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				var epochs, audits, documents, storedProfiles int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created'),(SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profiles)`).Scan(&epochs, &audits, &documents, &storedProfiles); err != nil {
					t.Fatal(err)
				}
				if epochs != 0 || audits != 0 || documents != 0 || storedProfiles != 0 {
					t.Fatalf("stale save persisted epochs=%d audits=%d documents=%d profiles=%d", epochs, audits, documents, storedProfiles)
				}
			})
		}
	}
}

// Constructed database/public-certificate evidence; never device-recorded.
func fileVaultLayerFixture(t *testing.T) (*testdb.Harness, *profiles.Service, *Authoring, *profiles.PostgresStore, *Worker, uuid.UUID, profiles.FileVaultEditorSaveRequest, profiles.FileVaultEditorSaveResponse, auth.Session) {
	t.Helper()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	owner := layerSession(t, h, "owner")
	certificate := []byte("synthetic-public-certificate")
	digest := sha256.Sum256(certificate)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, uuid.New(), certificate, digest[:], make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := profiles.NewService(delivery, v)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(a)
	request := profiles.FileVaultEditorSaveRequest{EnrolmentID: e.String(), DisplayName: "FileVault custody", ProfileIdentifier: "com.example.filevault-custody", Payload: []byte(`{"mode":"escrow_only","location":"IT"}`)}
	first, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-fixture-create")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	return h, service, a, delivery, worker, e, request, first, owner
}

func TestFileVaultGenericAuthoringRequiresASignedInOwner(t *testing.T) {
	t.Parallel()
	h, service, a, _, _, e, request, first, owner := fileVaultLayerFixture(t)
	ctx := context.Background()
	operator := layerSession(t, h, "operator")
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "unauthorized", ProfileDocumentID: uuid.MustParse(first.Document.ID)}, "filevault-generic-operator"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator document reference = %v", err)
	}
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "unauthorized", AbsentKeys: []string{"filevault"}}, "filevault-generic-tombstone"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator exclusion = %v", err)
	}
	if _, err := a.Revise(ctx, operator, uuid.MustParse(first.Assignment.LayerAssignmentID), RevisionInput{State: "retracted"}, "filevault-operator-retraction"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator FileVault retraction = %v", err)
	}
	if _, err := a.Create(ctx, owner, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "duplicate", ProfileDocumentID: uuid.MustParse(first.Document.ID)}, "filevault-generic-duplicate"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate singleton = %v", err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	request.DocumentID = first.Document.ID
	request.Payload = []byte(`{"mode":"exclude","location":"IT"}`)
	if _, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-no-identity-exclusion"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("exclusion by an Owner session without an identity=%v", err)
	}
	request.Payload = []byte(`{"mode":"escrow_only","location":"Desk"}`)
	if _, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-no-identity-presence"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("presence by an Owner session without an identity=%v", err)
	}
}

func TestFileVaultPresentExcludePresentRetainsDocumentCustody(t *testing.T) {
	t.Parallel()
	h, service, _, delivery, worker, e, request, first, owner := fileVaultLayerFixture(t)
	ctx := context.Background()
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var previousProfile uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1`, e).Scan(&previousProfile); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	var installedUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_uuid::text FROM mdm_profiles WHERE id=$1`, previousProfile).Scan(&installedUUID); err != nil {
		t.Fatal(err)
	}
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	next, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("presence install: %+v %v", next, err)
	}
	next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: empty})
	if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("presence probe: %+v %v", next, err)
	}
	installed, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": request.ProfileIdentifier, "PayloadUUID": installedUUID}}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: installed}); err != nil {
		t.Fatal(err)
	}
	// Constructed sealed-row marker proves policy exclusion never invokes
	// retention/shredding. Cryptographic ingestion is outside this test.
	var device string
	var recipient uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&device); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_filevault_escrow_keys WHERE state='active'`).Scan(&recipient); err != nil {
		t.Fatal(err)
	}
	custody, command := uuid.New(), uuid.New()
	marker := []byte("constructed-sealed-custody-marker")
	cms := sha256.Sum256(marker)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), empty); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state) VALUES($1,$2,$3,1,'security_info',$4,$5,$6,1,1,$7,$8,$9,'current')`, custody, device, e, command, recipient, cms[:], make([]byte, 12), marker, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profiles`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	request.DocumentID = first.Document.ID
	request.Payload = []byte(`{"mode":"exclude","location":"IT"}`)
	excluded, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-exclude-revision")
	if err != nil {
		t.Fatalf("true exclusion: %v", err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-exclude-revision"); !errors.Is(err, profiles.ErrForbidden) {
		t.Fatalf("stale exclusion replay=%v", err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if excluded.Document.ProfileID != "" || excluded.Document.CertificateUUID != "" || excluded.Document.EscrowEpoch != 0 || excluded.Assignment.ProfileUUID != "" {
		t.Fatalf("exclusion minted material: %+v", excluded)
	}
	got, err := service.GetFileVaultEditor(ctx, owner, first.Document.ID)
	if err != nil || got.RevisionID != excluded.Document.RevisionID || got.DisplayName != request.DisplayName || got.ProfileID != "" {
		t.Fatalf("absent document read: %+v %v", got, err)
	}
	var after, roles int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles),(SELECT count(*) FROM mdm_profile_document_payloads WHERE revision_id=$1)`, excluded.Document.RevisionID).Scan(&after, &roles); err != nil {
		t.Fatal(err)
	}
	if after != before || roles != 0 {
		t.Fatalf("exclusion minted profile/payload rows: before=%d after=%d roles=%d", before, after, roles)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var desired, state string
	var present bool
	var retained uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT entry.desired,a.desired_present,a.transition_state,u.profile_id FROM mdm_layer_device_state head JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation AND entry.canonical_key='filevault' JOIN mdm_layer_units u ON u.enrolment_id=head.enrolment_id JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id WHERE head.enrolment_id=$1`, e).Scan(&desired, &present, &state, &retained); err != nil {
		t.Fatal(err)
	}
	if desired != "absent" || present || state != "imperative_remove_pending" || retained != previousProfile {
		t.Fatalf("withdrawal desired=%s present=%t state=%s retained=%s", desired, present, state, retained)
	}
	var retainedCustody []byte
	var retainedState string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ciphertext,state FROM mdm_filevault_prk_escrow WHERE id=$1`, custody).Scan(&retainedCustody, &retainedState); err != nil || !bytes.Equal(retainedCustody, marker) || retainedState != "current" {
		t.Fatalf("exclusion changed custody: %s %v", retainedState, err)
	}
	verdict, err := filevault.ReadVerdict(ctx, h.ApplicationPool(), device, time.Now().UTC())
	if err != nil || verdict.State != "excluded_by_policy" || verdict.Recoverable {
		t.Fatalf("accepted exclusion verdict=%+v err=%v", verdict, err)
	}
	if issued, err := filevault.EnqueueSecurityInfo(ctx, h.ApplicationPool(), e, time.Now().UTC(), true); err != nil || issued {
		t.Fatalf("excluded ordinary probe issued=%t err=%v", issued, err)
	}
	next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "RemoveProfile" {
		t.Fatalf("actual material withdrawal: %+v %v", next, err)
	}
	var withdrawn uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ownership.profile_id FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_commands c ON c.id=queue.command_id WHERE c.command_uuid=$1`, next.Command.UUID).Scan(&withdrawn); err != nil || withdrawn != previousProfile {
		t.Fatalf("withdrawal profile=%s want=%s err=%v", withdrawn, previousProfile, err)
	}
	next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: empty})
	if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("withdrawal witness: %+v %v", next, err)
	}
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: absent}); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state != "absent" {
		t.Fatalf("device absence not established: %s %v", state, err)
	}
	request.Payload = []byte(`{"mode":"escrow_only","location":"Desk"}`)
	third, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-return-to-present")
	if err != nil {
		t.Fatal(err)
	}
	if third.Document.ID != first.Document.ID || third.Document.ProfileUUID != first.Document.ProfileUUID || third.Document.EscrowUUID != first.Document.EscrowUUID || third.Document.CertificateUUID != first.Document.CertificateUUID {
		t.Fatal("present/exclude/present changed document payload ownership")
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
}
