package mdm

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCheckInWarningOutcomes(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	db, app := h.MigrationPool(), h.ApplicationPool()
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		tag, err := db.Exec(ctx, query, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture affected %d rows: %v", tag.RowsAffected(), err)
		}
	}
	first, second := uuid.New(), uuid.New()
	for channel, id := range map[string]uuid.UUID{"first": first, "second": second} {
		exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,$2)`, channel, uuid.New())
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'com.apple.mgmt.test','magic','00',1)`, id, channel)
	}
	exec(`INSERT INTO mdm_enrolment_refusals(enrolment_id,authentication_generation,reason) SELECT $1,authentication_generation,'certificate' FROM mdm_devices WHERE device_channel_id='second'`, second)
	body := []byte("signed check-in")
	header, leaf := realDetachedSignature(t, body)
	digest := sha256.Sum256(leaf.Raw)
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,'first')`, digest[:], leaf.Raw, leaf.NotAfter)
	verifier, err := NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	verifier.now = func() time.Time { return leaf.NotBefore }
	handler := func(pool *pgxpool.Pool, status int) http.Handler {
		return WatchCheckIns(pool, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := verifier.VerifyRequest(r, body); err != nil {
				t.Errorf("signature: %v", err)
				w.WriteHeader(400)
				return
			}
			if status != 200 {
				w.WriteHeader(status)
			}
		}))
	}
	request := func(url string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url+CheckInPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Mdm-Signature", header)
		return req
	}
	send := func(pool *pgxpool.Pool, status int) {
		t.Helper()
		out := httptest.NewRecorder()
		handler(pool, status).ServeHTTP(out, request(""))
		if out.Code != status || out.Body.Len() != 0 {
			t.Fatalf("reply %d with %d bytes, want empty %d", out.Code, out.Body.Len(), status)
		}
	}
	check := func(id uuid.UUID, rows int, warning string) {
		t.Helper()
		var count int
		var reason string
		err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_refusals WHERE enrolment_id=$1),coalesce((SELECT reason FROM mdm_checkin_warnings WHERE enrolment_id=$1),'')`, id).Scan(&count, &reason)
		if err != nil || count != rows || reason != warning {
			t.Fatalf("got %d rows and %q, want %d and %q: %v", count, reason, rows, warning, err)
		}
	}
	// A retained issuance record alone cannot identify an active association.
	send(app, 400)
	check(first, 0, "")
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('first',$1)`, digest[:])
	exec(`UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, first)
	send(app, 400)
	check(first, 0, "")
	exec(`UPDATE mdm_enrolments SET checked_out=false,enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, first)
	send(app, 400)
	check(first, 0, "")
	exec(`UPDATE mdm_enrolments SET enabled=true,topic='com.apple.mgmt.test',push_magic='magic',token_hex='00',token_update_tally=1 WHERE id=$1`, first)
	send(app, 503)
	check(first, 0, "")
	send(app, 400)
	check(first, 1, "")
	exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id='first'`, uuid.New())
	send(app, 400)
	check(first, 1, "")
	send(app, 400)
	check(first, 1, "request")
	send(app, 302)
	check(first, 1, "request")

	t.Run("held lock", func(t *testing.T) {
		server := httptest.NewServer(handler(app, 200))
		defer server.Close()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		tag, err := tx.Exec(ctx, `SELECT 1 FROM mdm_enrolment_refusals WHERE enrolment_id=$1 FOR UPDATE`, first)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("lock: %v", err)
		}
		// Keep the lock until the HTTP reply arrives. Allow scheduling overhead
		// but stop a regression well before the normal operation deadline.
		client := server.Client()
		client.Timeout = 2 * time.Second
		start := time.Now()
		res, err := client.Do(request(server.URL))
		if err != nil {
			t.Fatalf("accepted check-in blocked by warning lock: %v", err)
		}
		defer func() { _ = res.Body.Close() }()
		elapsed := time.Since(start)
		t.Logf("accepted check-in returned %d after %v with lock held", res.StatusCode, elapsed)
		if res.StatusCode != 200 || elapsed > time.Second {
			t.Fatalf("locked warning delayed or changed reply: %d in %v", res.StatusCode, elapsed)
		}
		check(first, 1, "request")
	})
	send(app, 200)
	check(first, 0, "")
	check(second, 1, "certificate")
	failed, err := pgxpool.NewWithConfig(ctx, app.Config())
	if err != nil {
		t.Fatal(err)
	}
	failed.Close()
	send(failed, 200)
	send(failed, 400)
	check(first, 0, "")
}
