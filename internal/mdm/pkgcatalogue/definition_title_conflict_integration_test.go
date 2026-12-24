package pkgcatalogue_test

import (
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// contestTitle assigns the reviewed title's app to the Mac as a catalogue item.
func (f rolloutFixture) contestTitle(t *testing.T, e uuid.UUID) {
	t.Helper()
	const bundle = "COM.Example.Title"
	f.exec(t, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
 VALUES(gen_random_uuid(),'Same app','com.example.same.pkg','EXAMPLE001',$1,'CFBundleVersion',$2,clock_timestamp()) ON CONFLICT DO NOTHING`, bundle, f.owner.UserID)
	f.exec(t, `INSERT INTO mdm_package_catalogue_assignments(id,item_id,target_kind,enrolment_id,version_policy,created_by_user_id,created_at)
 SELECT gen_random_uuid(),id,'enrolment',$2,'follow-approved',$3,clock_timestamp() FROM mdm_package_catalogue_items WHERE target_bundle_identifier=$1`, bundle, e, f.owner.UserID)
}

func (f rolloutFixture) endContest(t *testing.T, e uuid.UUID) {
	t.Helper()
	f.exec(t, `UPDATE mdm_package_catalogue_assignments SET withdrawn_at=clock_timestamp(),withdrawn_by_user_id=$2 WHERE enrolment_id=$1 AND withdrawn_at IS NULL`, e, f.owner.UserID)
}

// A Mac can collect its commands before the rollout's next visit finds that
// another route has taken the title. Nothing that was queued may leave then.
func TestDefinitionRolloutKeepsQueuedWorkFromAContestedTitle(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t)}
	m.e = m.mac(t, 8191)
	token, _ := m.silentMac(t, m.e)
	seedDefinitionConsent(t, m.deliveryFixture, m.e, ignoreAllProfile(t), false)
	m.tick(t)
	m.answerInventory(t, m.e, apps())
	m.tick(t)

	contested := func(waiting string) {
		t.Helper()
		m.contestTitle(t, m.e)
		m.installs, m.profiles = 0, 0
		m.poll(t)
		if m.installs+m.profiles != 0 {
			t.Fatalf("the Mac was sent %s while another route delivered the title", waiting)
		}
		m.endContest(t, m.e)
		m.elapse(t)
		m.tick(t)
	}
	contested("the ignore-all preferences")
	m.poll(t)
	if !m.preferences {
		t.Fatal("the ignore-all preferences did not follow the conflict")
	}
	m.tick(t)
	contested("the definition files")
	m.poll(t)
	if m.installs != 1 {
		t.Fatalf("definition packages sent after the conflict = %d, want 1", m.installs)
	}
	m.report(t, token, definitionFixtureReading())
	m.tick(t)
	m.expect(t, m.e, "managed", "eligible", pkgcatalogue.RolloutInstallerPending)
	contested("the installer")
	m.report(t, token, definitionFixtureReading())
	m.tick(t)

	m.step(t, "send")
	handler := m.packageRoutes(t)
	m.contestTitle(t, m.e)
	if response := hostedHTTP(m.ctx, handler, m.manifest, ""); response.Code != http.StatusNotFound {
		t.Fatalf("installer manifest HTTP %d while another route delivers the title, want 404", response.Code)
	}
	m.endContest(t, m.e)
	m.downloadsInstaller(t, handler, m.manifest)
}

// One app has one update owner on a Mac. While another route delivers a title
// that was reviewed for the patcher, the Mac is held and is sent nothing, and
// the rollout goes on by itself once that route ends.
func TestDefinitionRolloutHoldsATitleDeliveredAnotherWay(t *testing.T) {
	t.Parallel()
	// The reviewed title is com.example.title: each route spells it differently.
	const other = "COM.Example.Title"
	for name, route := range map[string]struct {
		start, end func(*testing.T, rolloutFixture, uuid.UUID)
	}{
		"managed app declaration": {
			func(t *testing.T, f rolloutFixture, e uuid.UUID) {
				f.seedManagedAppDeclaration(t, e, "com.example.declared."+uuid.NewString(), `{"BundleID":"`+other+`"}`)
			},
			func(t *testing.T, f rolloutFixture, e uuid.UUID) {
				f.exec(t, `DELETE FROM mdm_declaration_assignments WHERE enrolment_id=$1`, e)
			},
		},
		"apps and books install": {
			func(t *testing.T, f rolloutFixture, e uuid.UUID) {
				unit := uuid.New()
				f.exec(t, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,$2,'{}')`, unit, unit.String())
				f.exec(t, `INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('444555666',$1,clock_timestamp()) ON CONFLICT DO NOTHING`, other)
				f.exec(t, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number) VALUES($1,$2,'444555666','STDQ',$3,'FIXTURE0001')`, uuid.New(), unit, e)
			},
			func(t *testing.T, f rolloutFixture, e uuid.UUID) {
				f.exec(t, `UPDATE mdm_apps_books_installs SET retired_at=clock_timestamp() WHERE enrolment_id=$1 AND retired_at IS NULL`, e)
			},
		},
		"catalogue assignment": {
			func(t *testing.T, f rolloutFixture, e uuid.UUID) { f.contestTitle(t, e) },
			func(t *testing.T, f rolloutFixture, e uuid.UUID) { f.endContest(t, e) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRolloutFixture(t)
			e := f.mac(t, 8191)
			seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
			f.tick(t)
			f.answerInventory(t, e, apps())

			route.start(t, f, e)
			f.tick(t)
			f.expect(t, e, "none", "held", pkgcatalogue.RolloutTitleManagedElsewhere)
			if got := f.shown(t, e); got.RolloutState != "held" || got.RolloutReason != pkgcatalogue.RolloutTitleManagedElsewhere {
				t.Fatalf("the conflict is not shown: %+v", got)
			}
			if n := f.commands(t, e, "InstallProfile") + f.deliveries(t, e); n != 0 {
				t.Fatalf("a contested Mac has %d installs queued", n)
			}

			route.end(t, f, e)
			f.tick(t)
			f.expect(t, e, "managed", "eligible", "")
			if n := f.commands(t, e, "InstallProfile"); n != 1 {
				t.Fatalf("ignore-all installs after the conflict ended = %d, want 1", n)
			}

			// A conflict that starts later also stops what is already queued.
			route.start(t, f, e)
			f.tick(t)
			f.expect(t, e, "managed", "held", pkgcatalogue.RolloutTitleManagedElsewhere)
			reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
			if err != nil || reply.Command != nil {
				t.Fatalf("a contested Mac was sent work: %s, %v", replyKind(reply), err)
			}
		})
	}
}
