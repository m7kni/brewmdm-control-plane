package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

func TestMaintenanceWindowActionRecords(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.MaintenanceWindows = &httpapi.MaintenanceWindowRoutesConfig{Sessions: kit.sessions, Service: maintenancewindow.NewService(kit.pool), ExpectedOrigin: agentKitOrigin}
	})
	const windows = "/api/v1/maintenance-windows"
	created := kit.console(http.MethodPost, windows, `{"name":"Fixture window","kind":"weekly","timeBasis":"device-local","weekdays":32,"startMinute":1020,"endMinute":1380,"scope":{"fleetWide":true,"groupIds":[]}}`, "")
	fleetMetaStatus(t, "create window", created, http.StatusCreated)
	var result struct{ Window maintenancewindow.Record }
	kit.decode(created, &result)
	id := result.Window.ID
	toggle := func(body string, enabled bool) time.Time {
		t.Helper()
		w := kit.console(http.MethodPut, windows+"/"+id, body, "")
		fleetMetaStatus(t, "set window", w, http.StatusOK)
		kit.decode(w, &result)
		if result.Window.ID != id || result.Window.Enabled != enabled {
			t.Fatalf("set window returned unexpected state: %+v", result.Window)
		}
		return result.Window.UpdatedAt
	}
	var since time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT clock_timestamp()`).Scan(&since); err != nil {
		t.Fatal(err)
	}
	off := toggle(`{"enabled":false}`, false)
	offRepeated := toggle(`{"enabled":false}`, false)
	on := toggle(`{"enabled":true}`, true)
	onRepeated := toggle(`{"enabled":true}`, true)

	var total, matched int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*), count(DISTINCT action) FILTER (
		WHERE actor_user_id=$2 AND schedule_id IS NULL AND subject='Fixture window' AND occurred_at >= $3
		AND ((action='disabled' AND occurred_at=$4) OR (action='enabled' AND occurred_at=$5)))
		FROM maintenance_window_audit WHERE window_id=$1 AND action IN ('enabled','disabled')`, id, kit.owner.UserID, since, off, on).Scan(&total, &matched); err != nil {
		t.Fatal(err)
	}
	if total != 2 || matched != 2 {
		t.Errorf("window action records = %d, matching actor and time = %d, want 2 each", total, matched)
	}
	if !offRepeated.Equal(off) || !onRepeated.Equal(on) {
		t.Error("repeating the current value changed the window timestamp")
	}

	fleetMetaExec(kit, `ALTER TABLE maintenance_window_audit ADD CONSTRAINT fixture_action_check CHECK (action <> 'disabled') NOT VALID`)
	w := kit.console(http.MethodPut, windows+"/"+id, `{"enabled":false}`, "")
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("status with audit insert refused = %d, want 503", w.Code)
	}
	var enabled bool
	var updatedAt time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT enabled,updated_at FROM maintenance_windows WHERE id=$1`, id).Scan(&enabled, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if !enabled || !updatedAt.Equal(result.Window.UpdatedAt) {
		t.Error("window state changed after the audit insert was refused")
	}
}

// linkRecordAuthority replaces the verified OIDC provider boundary. Admission
// and policy reads still use the person's saved state in PostgreSQL.
type linkRecordAuthority struct{}

func (linkRecordAuthority) LockEnrolmentIdentityTx(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT state='active' FROM users WHERE id=$1 FOR SHARE`, identity.UserID).Scan(&active)
	return active, err
}

func TestEnrolmentLinkActionRecords(t *testing.T) {
	t.Parallel()
	var portal *userenrol.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		lifecycle := enrolmentProfileLifecycle(kit)
		var err error
		portal, err = userenrol.New(userenrol.Config{Pool: kit.pool, Audit: audit.NewPostgresAppender(), Settings: runtimesettings.NewEnrolmentPageSettings(kit.pool), Authority: linkRecordAuthority{}, Profiles: lifecycle})
		if err != nil {
			t.Fatal(err)
		}
		config.MDMEnrolmentLifecycle = &httpapi.MDMEnrolmentLifecycleRoutesConfig{Sessions: kit.sessions, Service: lifecycle, Links: lifecycle, ExpectedOrigin: agentKitOrigin}
		config.OIDC = oidc.NewUnavailableHTTPRoutesConfig(kit.sessions, agentKitOrigin)
		config.UserEnrolment = &httpapi.UserEnrolmentRoutesConfig{Service: portal, ExpectedOrigin: agentKitOrigin, Ceremony: &oidc.EnrolmentHTTP{}}
	})
	var databaseNow time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"platform": "macOS", "requireSignIn": true, "expiresAt": databaseNow.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	created := kit.console(http.MethodPost, "/api/v1/mdm/enrolment-links", string(body), "fixture-invitation-records")
	if created.Code != http.StatusCreated {
		t.Fatalf("create invitation status = %d, want 201", created.Code)
	}
	var link struct {
		Link     struct{ ID uuid.UUID }
		ShareURL string
	}
	kit.decode(created, &link)
	_, token, ok := strings.Cut(link.ShareURL, "#link=")
	if link.Link.ID == uuid.Nil || !ok || token == "" {
		t.Fatal("invitation response is missing its ID or share fragment")
	}

	setPolicy := func(key, value string) {
		t.Helper()
		fleetMetaExec(kit, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
			VALUES($1,$2::jsonb,1,$3,$4,clock_timestamp()) ON CONFLICT (key) DO UPDATE SET value=excluded.value`, key, value, kit.owner.UserID, kit.owner.ID)
	}
	for _, scenario := range []struct {
		name   string
		reason string
	}{
		{"inactive person", "user-inactive"},
		{"group policy", "group-not-allowed"},
		{"page policy", "page-off"},
		{"final policy check", "page-off"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			setPolicy("enrolmentPage.enabled", "true")
			setPolicy("enrolmentPage.scimGroups", `[]`)
			person := oidc.EnrolmentIdentity{UserID: uuid.New(), IdentityID: uuid.New(), AuthorityDigest: sha256.Sum256([]byte("verified fixture identity"))}
			fleetMetaExec(kit, `INSERT INTO users(id,state) VALUES($1,'active')`, person.UserID)
			testdb.SeedStartupBoundIdentity(kit.ctx, t, kit.pool, person.IdentityID, person.UserID)
			var session oidc.EnrolmentSession
			if err := store.WithTx(kit.ctx, kit.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				now, err := store.DatabaseNow(kit.ctx, tx)
				if err == nil {
					session, err = portal.RecordSignInTx(kit.ctx, tx, person, now)
				}
				return err
			}); err != nil || session.Token == "" {
				t.Fatalf("start page session: %v", err)
			}
			switch scenario.name {
			case "inactive person":
				fleetMetaExec(kit, `UPDATE users SET state='disabled' WHERE id=$1`, person.UserID)
			case "group policy":
				setPolicy("enrolmentPage.scimGroups", `["fixture-staff"]`)
			case "page policy":
				setPolicy("enrolmentPage.enabled", "false")
			case "final policy check":
				// Close the page only after a profile has been prepared and
				// the provisional use has been recorded in the request's tx.
				fleetMetaExec(kit, `CREATE FUNCTION fixture_close_page() RETURNS trigger LANGUAGE plpgsql AS $$
					BEGIN UPDATE public.runtime_settings SET value='false' WHERE key='enrolmentPage.enabled'; RETURN NEW; END; $$;
					CREATE TRIGGER fixture_close_page AFTER UPDATE OF uses ON mdm_enrolment_links FOR EACH ROW EXECUTE FUNCTION fixture_close_page()`)
			}
			r := kit.request(http.MethodPost, "/api/v1/user-enrolment/link-profile", url.Values{"token": {token}}.Encode(), "")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", agentKitOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.AddCookie(&http.Cookie{Name: oidc.EnrolmentSessionCookie, Value: session.Token}) // #nosec G124 -- request cookie, not a response cookie.
			w := kit.serve(r)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != oidc.EnrolmentPagePath+"?invitation=refused" || w.Body.Len() != 0 || w.Header().Get("Content-Disposition") != "" {
				t.Fatalf("redemption status = %d, location = %q, body bytes = %d", w.Code, w.Header().Get("Location"), w.Body.Len())
			}
			var total, matched int
			if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*), count(*) FILTER (
				WHERE subject_id=$1 AND data=jsonb_build_object('schemaVersion',1,'stage','profile','reason',$2::text))
				FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id=$1`, person.UserID, scenario.reason).Scan(&total, &matched); err != nil {
				t.Fatal(err)
			}
			if total != 1 || matched != 1 {
				t.Errorf("profile decision records = %d, matching reason = %d, want 1 each", total, matched)
			}
			var uses int64
			var challenges, templates, usedEvents int
			if err := kit.pool.QueryRow(kit.ctx, `SELECT uses,
				(SELECT count(*) FROM mdm_scep_challenges),
				(SELECT count(*) FROM mdm_identity_renewal_profiles),
				(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment-link.used' AND subject_id=$1)
				FROM mdm_enrolment_links WHERE id=$1`, link.Link.ID).Scan(&uses, &challenges, &templates, &usedEvents); err != nil {
				t.Fatal(err)
			}
			if uses != 0 || challenges != 0 || templates != 0 || usedEvents != 0 {
				t.Errorf("redemption persisted uses/challenges/templates/use events = %d/%d/%d/%d, want all zero", uses, challenges, templates, usedEvents)
			}
		})
	}
}
