package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

func TestAuditTimelineServesStoredSensitiveMDMReadsPostgres(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startQ1SchemaHarness(t)
	pool := h.ApplicationPool()
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	token, csrf := bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	if _, err := pool.Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, td[:], cd[:]); err != nil {
		t.Fatal(err)
	}
	actor, subject := uuid.MustParse(session.UserID), uuid.New()
	at := time.Now().UTC().Truncate(time.Microsecond)
	location, err := audit.NewMDMLocationRead(actor, subject, true, at)
	if err != nil {
		t.Fatal(err)
	}
	bypass, err := audit.NewMDMActivationLockBypassRevealed(actor, subject, uuid.New(), uuid.NullUUID{}, true, "device_recovery", audit.MDMSecretRevealStepUpWindow, at)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		appender := audit.NewPostgresAppender()
		if err := appender.Append(ctx, tx, location); err != nil {
			return err
		}
		return appender.Append(ctx, tx, bypass)
	}); err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, ownerOperationRequest(http.MethodGet, path, "", token, csrf).WithContext(ctx))
		return response
	}

	const timelinePath = "/api/v1/audit-events/timeline?"
	const cataloguePath = "/api/v1/audit-events/export-event-types"
	want := []string{string(audit.MDMLocationRead), string(audit.MDMActivationLockBypassRevealed)}
	for _, name := range want {
		t.Run(name, func(t *testing.T) {
			// The reveal appender uses the database clock after taking the actor lock.
			var storedID string
			var storedAt time.Time
			if err := pool.QueryRow(ctx, `SELECT id::text, occurred_at FROM audit_events WHERE event_type=$1 AND actor_user_id=$2 AND subject_id=$3`, name, actor, subject).Scan(&storedID, &storedAt); err != nil {
				t.Fatal(err)
			}
			filters := url.Values{"category": {"mdm"}, "eventNames": {name}}
			response := get(timelinePath + filters.Encode())
			if response.Code != http.StatusOK {
				t.Fatalf("stored event filter %q: HTTP %d, want 200", name, response.Code)
			}
			var page auditexport.TimelinePage
			decoder := json.NewDecoder(response.Body)
			decoder.DisallowUnknownFields() // The timeline must not return the stored event data.
			if err := decoder.Decode(&page); err != nil {
				t.Fatalf("timeline projection: %v", err)
			}
			if len(page.Items) != 1 {
				t.Fatalf("timeline returned %d rows, want the selected event only", len(page.Items))
			}
			row := page.Items[0]
			if row.ID != storedID || row.EventType != name || !row.OccurredAt.Equal(storedAt) ||
				row.ActorUserID == nil || *row.ActorUserID != actor.String() || row.SubjectID == nil || *row.SubjectID != subject.String() ||
				row.ActorDeviceID != nil || row.ExportSummary != nil {
				t.Fatalf("timeline returned the wrong audit facts for %q", name)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("timeline response can be cached")
			}
		})
	}

	response := get(cataloguePath)
	if response.Code != http.StatusOK {
		t.Fatalf("audit event catalogue: HTTP %d, want 200", response.Code)
	}
	var catalogue struct{ Items []string }
	if err := json.NewDecoder(response.Body).Decode(&catalogue); err != nil {
		t.Fatal(err)
	}
	for _, name := range want {
		if !slices.Contains(catalogue.Items, name) {
			t.Errorf("audit event picker is missing %q", name)
		}
	}

	t.Run("sensitive-category", func(t *testing.T) {
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			appendEntry := func(entry audit.Entry, err error) error {
				if err != nil {
					return err
				}
				return audit.NewPostgresAppender().Append(ctx, tx, entry)
			}
			if err := appendEntry(audit.NewEndpointSecretMetadataList(actor.String(), 3)); err != nil {
				return err
			}
			if err := appendEntry(audit.NewExportDownloaded(actor.String(), uuid.NewString())); err != nil {
				return err
			}
			if err := appendEntry(audit.NewMDMLocalAdminPasswordRevealed(actor, subject, uuid.New(), "current", true, "device_recovery", at)); err != nil {
				return err
			}
			if err := appendEntry(audit.NewMDMRecoveryLockPasswordRevealed(actor, subject, uuid.New(), "current", true, "device_recovery", at)); err != nil {
				return err
			}
			if err := appendEntry(audit.NewMDMDeclarationRevisionValuesRead(actor, uuid.New(), uuid.New(), uuid.New())); err != nil {
				return err
			}
			// A Recovery Lock change request is custody, not a read of the value.
			if err := appendEntry(audit.NewMDMRecoveryLockChangeRequested(actor, subject, uuid.New(), uuid.New(), "rotate", at)); err != nil {
				return err
			}
			if err := appendEntry(audit.NewUserAuthenticated(actor.String())); err != nil {
				return err
			}
			// These FileVault and burst ledger entries carry metadata only, like their writers.
			windowEnd := at.Add(time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds) * time.Second)
			_, err := tx.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES
				('mdm.profile.downloaded', $1, $2, $3, jsonb_build_object('schemaVersion',1,'profileId',$2::uuid,'source','delivery','signed',false,
					'enrolmentId',gen_random_uuid(),'deliveryId',gen_random_uuid(),'sessionId',$6::uuid)),
				('mdm.filevault.prk-revealed', $1, $2, $3, '{"schemaVersion":1,"prkGeneration":1,"fallbackGeneration":null,"reasonCode":"device_recovery"}'),
				('mdm.filevault.reveal-burst', NULL, NULL, $3, '{"schemaVersion":1,"reason":"reveal_burst"}'),
				('sensitive.reveal.burst', $1, NULL, $3, jsonb_build_object('schemaVersion',1,'reason','reveal_burst','windowStartedAt',$4::text,'windowEndsAt',$5::text))`,
				actor, subject, at, at.Format(time.RFC3339Nano), windowEnd.Format(time.RFC3339Nano), session.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		filters := url.Values{"category": {"sensitive"}}
		response := get(timelinePath + filters.Encode())
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Sensitive access timeline: HTTP %d, want uncached 200", response.Code)
		}
		var page auditexport.TimelinePage
		decoder := json.NewDecoder(response.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&page); err != nil {
			t.Fatalf("Sensitive access metadata projection: %v", err)
		}
		wantNames := []string{
			"export.downloaded", "mdm.activation-lock.bypass-code-revealed", "mdm.declaration.revision-values-read",
			"mdm.filevault.prk-revealed", "mdm.filevault.reveal-burst", "mdm.local-admin.password-revealed", "mdm.location.read",
			"mdm.profile.downloaded", "mdm.recovery-lock.password-revealed", "sensitive.reveal.burst", "sensitive.value.read",
		}
		gotNames := make([]string, 0, len(page.Items))
		timeline := make(map[string]string, len(page.Items))
		for _, item := range page.Items {
			gotNames = append(gotNames, item.EventType)
			timeline[item.ID] = item.EventType
		}
		slices.Sort(gotNames)
		if !slices.Equal(gotNames, wantNames) || page.WindowToken == "" {
			t.Fatalf("Sensitive access event types = %v, want %v and a signed window", gotNames, wantNames)
		}

		filters.Set("actor", actor.String())
		filters.Set("eventNames", "mdm.location.read,user.authenticated")
		narrowed := get(timelinePath + filters.Encode())
		var selected auditexport.TimelinePage
		if narrowed.Code != http.StatusOK || json.NewDecoder(narrowed.Body).Decode(&selected) != nil ||
			len(selected.Items) != 1 || selected.Items[0].EventType != "mdm.location.read" {
			t.Fatalf("Sensitive access intersection: HTTP %d, want only the location read", narrowed.Code)
		}

		body, err := json.Marshal(map[string]any{"format": "json", "scope": auditexport.Scope{Category: "sensitive", WindowToken: page.WindowToken}})
		if err != nil {
			t.Fatal(err)
		}
		artifact := httptest.NewRecorder()
		router.ServeHTTP(artifact, ownerOperationRequest(http.MethodPost, "/api/v1/audit-events/export", string(body), token, csrf).WithContext(ctx))
		if artifact.Code != http.StatusCreated {
			t.Fatalf("export current Sensitive access filters: HTTP %d, want 201", artifact.Code)
		}
		var exported struct {
			Rows []auditexport.Event `json:"rows"`
		}
		if err := json.NewDecoder(artifact.Body).Decode(&exported); err != nil {
			t.Fatal(err)
		}
		rows := make(map[string]string, len(exported.Rows))
		for _, row := range exported.Rows {
			rows[row.ID] = row.EventType
		}
		if len(exported.Rows) != len(page.Items) || !maps.Equal(rows, timeline) {
			t.Fatal("signed-window export did not return exactly the viewed events")
		}
	})

	// Neither route should reveal evidence to a session without audit.read.
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{cataloguePath, timelinePath + url.Values{"eventNames": {want[0]}}.Encode(), timelinePath + "category=sensitive"} {
		if response := get(path); response.Code != http.StatusUnauthorized || bytes.Contains(response.Body.Bytes(), []byte(subject.String())) {
			t.Errorf("%s returned evidence or HTTP %d, want 401 without evidence", path, response.Code)
		}
	}
}
