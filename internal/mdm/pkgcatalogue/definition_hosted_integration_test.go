package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/micromdm/plist"
)

const definitionInstallerID = "com.example.definitions.pkg"

func TestHostedReviewedDefinitionPackage(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.service.SetPatcherReviewForTest((&patcherReview{}).check)
	e := f.mac(t, 8191)
	attempt, assignment, body := seedDefinitionDelivery(t, f, e, false)
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command == nil {
		t.Fatal("approved reviewed definitions did not reach the hosted command")
	}
	var install struct {
		CommandUUID string
		Command     struct{ RequestType, ManifestURL string }
	}
	if err := plist.Unmarshal(reply.Body, &install); err != nil || install.Command.RequestType != "InstallEnterpriseApplication" {
		t.Fatal("the Mac did not receive an enterprise install command")
	}
	manifestURL := install.Command.ManifestURL
	id, _ := hostedParts(t, manifestURL, "manifest.plist")
	if id != attempt {
		t.Fatal("the command did not name its own delivery attempt")
	}
	response := hostedHTTP(f.ctx, handler, manifestURL, "")
	if response.Code != http.StatusOK {
		t.Fatalf("approved definitions manifest: HTTP %d, want 200", response.Code)
	}
	var manifest struct {
		Items []struct {
			Assets []struct {
				URL    string `plist:"url"`
				SHA256 string `plist:"sha256"`
				Kind   string `plist:"kind"`
			} `plist:"assets"`
			Metadata struct {
				Identifier string `plist:"bundle-identifier"`
				Version    string `plist:"bundle-version"`
			} `plist:"metadata"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(response.Body.Bytes(), &manifest); err != nil || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatal("expected one package asset")
	}
	item, digest := manifest.Items[0], sha256.Sum256(body)
	if item.Metadata.Identifier != definitionInstallerID || item.Metadata.Version != "1.2.3" || item.Assets[0].SHA256 != hex.EncodeToString(digest[:]) || item.Assets[0].Kind != "software-package" {
		t.Fatal("the manifest did not use the approved package identity, version and digest")
	}
	packageURL := item.Assets[0].URL
	if response := hostedHTTP(f.ctx, handler, packageURL, ""); response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), body) {
		t.Fatalf("package HTTP %d; expected the exact approved object", response.Code)
	}
	f.answered(t, e, install.CommandUUID, "Acknowledged")
	var unverified bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT verification_state='acknowledged' AND acknowledged_at IS NOT NULL
 AND num_nonnulls(bundle_identifier,expected_version,verified_at,verification_deadline,verification_command_id)=0
 AND NOT EXISTS (SELECT 1 FROM third_party_patcher_file_observations WHERE attempt_id=$1)
 FROM mdm_enterprise_application_deliveries WHERE id=$1`, attempt).Scan(&unverified); err != nil || !unverified {
		t.Fatalf("acknowledgement was not kept separate from file evidence: %v", err)
	}
	if response := hostedHTTP(f.ctx, handler, packageURL, ""); response.Code != http.StatusOK {
		t.Fatalf("acknowledged command must still be able to fetch: HTTP %d", response.Code)
	}
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.owner)
	if err != nil || !slices.ContainsFunc(catalogue.Items, func(item pkgcatalogue.Item) bool { return item.ID == f.item.String() }) ||
		slices.ContainsFunc(catalogue.Items, func(item pkgcatalogue.Item) bool { return item.InstallerIdentifier == definitionInstallerID }) {
		t.Fatalf("the app catalogue did not keep files-only and app items separate: %v", err)
	}

	refused := func(why string) {
		t.Helper()
		for resource, url := range map[string]string{"manifest": manifestURL, "package": packageURL} {
			if response := hostedHTTP(f.ctx, handler, url, ""); response.Code != http.StatusNotFound {
				t.Errorf("%s (%s): HTTP %d, want 404", why, resource, response.Code)
			}
		}
	}
	exec := definitionFixtureExec(t, f)
	exec(`UPDATE third_party_patcher_enrolment_states SET desired_publication=2 WHERE enrolment_id=$1`, e)
	refused("superseded publication")
	exec(`UPDATE third_party_patcher_enrolment_states SET desired_publication=1 WHERE enrolment_id=$1`, e)
	if response := hostedHTTP(f.ctx, handler, packageURL, ""); response.Code != http.StatusOK {
		t.Fatalf("restored publication: HTTP %d", response.Code)
	}
	exec(`UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2,withdrawn_by_session_id=$3 WHERE id=$1`, assignment, f.owner.UserID, f.owner.ID)
	refused("withdrawn consent")
}

func TestHostedReviewedDefinitionPackageRefusesDifferentTree(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.service.SetPatcherReviewForTest((&patcherReview{}).check)
	e := f.mac(t, 8191)
	seedDefinitionDelivery(t, f, e, true)
	f.notSent(t, e, "approved package with different file bytes from the review")
}

func definitionFixtureExec(t *testing.T, f deliveryFixture) func(string, ...any) {
	t.Helper()
	return func(sql string, args ...any) {
		t.Helper()
		if tag, err := f.h.ApplicationPool().Exec(f.ctx, sql, args...); err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("definition delivery fixture: %v (%s)", err, tag)
		}
	}
}

// Seed the already-qualified input at the storage boundary. There is no real
// signer, publication action, installer execution or agent file observation in
// this proof. The production insert triggers still validate the binding.
func seedDefinitionDelivery(t *testing.T, f deliveryFixture, enrolment uuid.UUID, mismatchedTree bool) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	assignment, filesRevision, body := seedDefinitionConsent(t, f, enrolment, "ignore all", mismatchedTree)
	return queueDefinitionDelivery(t, f, enrolment, assignment, filesRevision, body)
}

func queueDefinitionDelivery(t *testing.T, f deliveryFixture, enrolment, assignment, filesRevision uuid.UUID, body []byte) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	exec := definitionFixtureExec(t, f)
	digest := sha256.Sum256(body)
	binding, attempt, commandID, queue := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	var generation uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT d.authentication_generation FROM mdm_devices d JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, enrolment).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO third_party_patcher_enrolment_states(enrolment_id,authentication_generation,custody,decision_state,desired_publication,desired_catalogue_release,
 desired_installer_sha256,desired_preferences_sha256,observed_installation,evaluated_at,updated_at)
 VALUES($1,$2,'managed','eligible',1,'4.1.0-160',sha256('installer'::bytea),sha256('ignore all'::bytea),'absent',now(),now())`, enrolment, generation)
	seedAppliedIgnoreAll(t, f, enrolment)
	// The rollout decides eligibility only on a current app inventory, and
	// nothing is sent without one.
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, enrolment, apps())
	exec(`INSERT INTO third_party_patcher_definition_deliveries(id,enrolment_id,patcher_generation,patcher_assignment_id,patcher_publication,definition_revision_id,created_at)
 VALUES($1,$2,$3,$4,1,$5,clock_timestamp())`, binding, enrolment, generation, assignment, filesRevision)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 VALUES($1,$2,'InstallEnterpriseApplication',$3,now()+interval '1 hour')`, commandID, commandID.String(), appinstall.HostedCommandBody())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,coalesce(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, enrolment, commandID)
	exec(`INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,
 patcher_publication,patcher_generation,patcher_assignment_id,definition_delivery_id,requested_at)
 VALUES($1,$2,$3,'https://packages.example.test/manifest','sealed','https://packages.example.test/package',$4,$5,1,$6,$7,$8,clock_timestamp())`, attempt, enrolment, commandID.String(), digest[:], len(body), generation, assignment, binding)
	exec(`INSERT INTO mdm_hosted_package_deliveries(delivery_id) VALUES($1)`, attempt)
	return attempt, assignment, body
}

// seedDefinitionConsent records the reviewed packages, their publications and
// one Mac's opted-in assignment. Nothing is queued or held for the Mac. It
// returns the assignment, the definitions revision and the package.
func seedDefinitionConsent(t *testing.T, f deliveryFixture, enrolment uuid.UUID, preferences string, mismatchedTree bool) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	return seedConsent(t, f, enrolment, []byte(preferences), nil, mismatchedTree)
}

// seedConsent also takes the preferences that start the title. Without them the
// consent is one recorded before titles could be started.
func seedConsent(t *testing.T, f deliveryFixture, enrolment uuid.UUID, preferences, titlePreferences []byte, mismatchedTree bool) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	return seedLabelledConsent(t, f, enrolment, preferences, titlePreferences, mismatchedTree, "example", "example")
}

// seedLabelledConsent names the title by label in the catalogue and in the
// review. The reviewed definitions know it as canonical.
func seedLabelledConsent(t *testing.T, f deliveryFixture, enrolment uuid.UUID, preferences, titlePreferences []byte, mismatchedTree bool, label, canonical string) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	review := thirdpartypatcher.DefinitionPayload{Root: definitionRoot, CanonicalLabel: canonical, Files: definitionFixtureReading()}
	f.service.SetDefinitionReaderForTest(review)
	return seedReviewedConsent(t, f, enrolment, preferences, titlePreferences, mismatchedTree, label, review)
}

func seedReviewedConsent(t *testing.T, f deliveryFixture, enrolment uuid.UUID, preferences, titlePreferences []byte, mismatchedTree bool, label string, review thirdpartypatcher.DefinitionPayload) (uuid.UUID, uuid.UUID, []byte) {
	t.Helper()
	exec := definitionFixtureExec(t, f)
	user, session := f.owner.UserID, f.owner.ID
	installer, installerRevision, files, filesRevision, title := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	assignment := uuid.New()

	// The separate definition component has an installer identifier, but no
	// app bundle in PackageInfo. Its payload stands in for reviewed file bytes.
	var metadata []map[string]any
	var payload []byte
	for i, entry := range review.Files {
		path := entry.Path
		file := []byte("# inert fixture for " + path + "\n")
		hash := sha256.Sum256(file)
		digest := hex.EncodeToString(hash[:])
		if mismatchedTree && i == 0 {
			// Both snapshots are internally valid but refer to different bytes.
			file[0] = ' '
			other := sha256.Sum256(file)
			digest = hex.EncodeToString(other[:])
		}
		metadata = append(metadata, map[string]any{"path": path, "size": len(file), "sha256": digest, "uid": 0, "gid": 0, "mode": 0o755})
		payload = append(payload, file...)
	}
	body := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Identifier, p.OmitBundle, p.Payload = definitionInstallerID, true, payload
	})
	digest := sha256.Sum256(body)
	for _, object := range [][]byte{body, []byte("installer")} {
		name := sha256.Sum256(object)
		if err := os.WriteFile(filepath.Join(f.storeDir, hex.EncodeToString(name[:])), object, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	reviewBytes, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := json.Marshal(map[string]json.RawMessage{"definitions": reviewBytes})
	if err != nil {
		t.Fatal(err)
	}

	exec(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Installer','com.example.patcher.pkg','EXAMPLE001',$6,'CFBundleVersion',$4,now(),'command',NULL),
       ($2,'Fixture Definitions',$5,'EXAMPLE001',NULL,NULL,$4,now(),'definitions',NULL),
       ($3,'Fixture Title','com.example.title.pkg','EXAMPLE001','com.example.title','CFBundleVersion',$4,now(),'patcher',$7)`, installer, files, title, user, definitionInstallerID, aaprelease.Pinned().BundleIdentifier, label)
	exec(`INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at,definition_files)
 VALUES($1,$2,1,sha256('installer'::bytea),9,concat_ws('.', '4.1.0', '160'),'160','EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$7,now(),$7,now(),NULL),
       ($3,$4,1,$5,$6,'1.2.3',NULL,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$7,now(),$7,now(),$8)`, installerRevision, installer, filesRevision, files, digest[:], len(body), user, metadata)
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES('mdm.appAutoPatch.rolloutOptIn','true',1,$1,$2,now())`, user, session)
	exec(`INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,enrolment_id,effect,publication_policy,created_by_user_id,created_by_session_id,created_at,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256)
 VALUES($1,'enrolment',$2,'include','fixed',$3,$4,now(),'4.1.0-160',sha256('installer'::bytea),sha256($8::bytea),sha256('review'::bytea),true,
 jsonb_build_array(jsonb_build_object('itemId',$5::uuid,'patcherLabel',$10::text,'targetBundleIdentifier','com.example.title','publisherTeamId','EXAMPLE001','install','update')),
 sha256($7::bytea),$6,sha256($8::bytea),sha256($9::bytea))`, assignment, enrolment, user, session, title, filesRevision, reviewBytes, preferences, titlePreferences, label)
	exec(`INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES(1,'4.1.0-160',$3,$1,$2,now()),(2,'4.1.0-160',$3,$1,$2,now())`, user, session, settings)
	exec(`INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at,
 reviewed_content_sha256,installer_revision_id,labels_sha256,definition_revision_id,ignore_all_sha256,title_preferences_profile)
 SELECT v.revision,v.revision,a.reviewed_release,$5::bytea,$2,$3,now(),a.reviewed_content_sha256,$4,a.reviewed_labels_sha256,a.definition_revision_id,a.ignore_all_sha256,$6::bytea
 FROM third_party_patcher_rollout_assignments a CROSS JOIN third_party_patcher_profile_revisions v WHERE a.id=$1`, assignment, user, session, installerRevision, preferences, titlePreferences)
	return assignment, filesRevision, body
}

func seedAppliedIgnoreAll(t *testing.T, f deliveryFixture, enrolment uuid.UUID) {
	t.Helper()
	exec := definitionFixtureExec(t, f)
	profile, assignment, receipt, action, cmd, queue := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	const identifier = "com.brewmdm.third-party-patcher.fixture"
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,gen_random_uuid(),'ignore all',sha256('ignore all'::bytea),ARRAY['com.example.payload'],'patcher_publication')`, profile, identifier)
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,
 route_reason,route_input_digest,generation,transition_state,owner)
 VALUES($1,$2,$3,$4,$4,true,'imperative','imperative','imperative_below_product_floor',sha256('ignore all'::bytea),1,'effective','patcher')`, assignment, enrolment, identifier, profile)
	exec(`INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,desired_profile_id,desired_present,authorised_profile_set_digest,patcher_publication)
 VALUES($1,sha256(uuid_send($1)),sha256('ignore all'::bytea),$2,1,'patcher_rollout',$3,true,sha256('ignore all'::bytea),1)`, receipt, assignment, profile)
	exec(`UPDATE mdm_profile_assignments SET authority_receipt_id=$2 WHERE id=$1`, assignment, receipt)
	exec(`INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,state) VALUES($1,$2,1,'install',$3,'acknowledged')`, action, assignment, profile)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile','fixture',now()+interval '1 hour')`, cmd, cmd.String())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,sent_at,attempts)
 SELECT $1,$2,$3,coalesce(max(queue_position),0)+1,'acknowledged',clock_timestamp(),1 FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, enrolment, cmd)
	exec(`INSERT INTO mdm_profile_command_ownership(queue_id,assignment_id,generation,action_id,profile_id,command_uuid) VALUES($1,$2,1,$3,$4,$5)`, queue, assignment, action, profile, cmd.String())
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, enrolment, cmd)
}
