package notification

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSensitiveMetadataReadUsesExistingAuditNotificationBridge(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	actor, sink := uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
	exec(`INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, actor)
	exec(`INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), actor)
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'sensitive.value.read',$3,clock_timestamp())`, uuid.New(), sink, actor)
	// Retain a real encrypted secret behind the detail subject. The renderer
	// must not resolve its names or ciphertext, derive value facts, or echo text.
	secret, revision := uuid.New(), uuid.New()
	const secretName = "PRIVATE_NOTIFICATION_NAME_7D3F"
	const environmentName = "PRIVATE_NOTIFICATION_ENV_36E2"
	const freeText = "PRIVATE_NOTIFICATION_FREE_TEXT_95A1"
	const valueCanary = "private-notification-value-canary-"
	value := strings.Repeat(valueCanary, 73)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cipher.Seal(ctx, revision.String(), []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, secret, secretName+" "+freeText, environmentName, actor)
	exec(`INSERT INTO endpoint_secret_revisions(id,secret_id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, revision, secret, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor)
	exec(`UPDATE endpoint_secrets SET current_revision_id=$2 WHERE id=$1`, secret, revision)
	entry, err := audit.NewEndpointSecretMetadataDetail(actor.String(), secret.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, entry) }); err != nil {
		t.Fatal(err)
	}
	var delivery outbox.Delivery
	delivery.Topic = outbox.TopicAuditEventRecorded
	if err := pool.QueryRow(ctx, `SELECT id::text,payload->>'auditEventId' FROM outbox_events WHERE topic='audit.event-recorded'`).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := bridge.Dispatch(ctx, delivery); err != nil {
			t.Fatal(err)
		}
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("metadata audit replay produced %d intents, want 1", got)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	presentation, data, err := dispatcher.notificationMessageData(ctx, SensitiveValueRead, uuid.MustParse(delivery.AuditEventID))
	if err != nil {
		t.Fatal(err)
	}
	if presentation.Template != "sensitive-value-read" || data.Link != "https://control.example.test/activity/audit-export" || strings.Contains(data.Summary, "revealed a secret") {
		t.Fatalf("unexpected sensitive notification presentation: %#v", data)
	}
	var occurredAt time.Time
	if err := pool.QueryRow(ctx, `SELECT occurred_at FROM audit_events WHERE id=$1`, delivery.AuditEventID).Scan(&occurredAt); err != nil {
		t.Fatal(err)
	}
	// Facts are a closed metadata projection, never arbitrary audit data. This
	// also refuses lengths, digests and free text even if a canary misses them.
	if len(data.Facts) != 2 || data.Facts[0] != (emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(occurredAt)}) || data.Facts[1] != (emailtmpl.Fact{Label: "Event record", Value: delivery.AuditEventID}) {
		t.Fatal("sensitive notification admitted non-metadata facts")
	}
	htmlBody, textBody, err := emailtmpl.Render(presentation.Template, data)
	if err != nil || htmlBody == "" || textBody == "" {
		t.Fatalf("actual sensitive notification template unavailable: %v", err)
	}
	for _, body := range []string{htmlBody, textBody} {
		if !strings.Contains(body, delivery.AuditEventID) || !strings.Contains(body, "Occurred") {
			t.Fatal("renderer did not observe the actual audit notification metadata")
		}
	}
	digest := sha256.Sum256([]byte(value))
	for _, canary := range []string{secretName, environmentName, freeText, valueCanary, value, hex.EncodeToString(sealed.Ciphertext), base64.StdEncoding.EncodeToString(sealed.Ciphertext), hex.EncodeToString(digest[:]), strconv.Itoa(len(value))} {
		if strings.Contains(presentation.Subject, canary) || strings.Contains(htmlBody, canary) || strings.Contains(textBody, canary) {
			t.Fatal("private canary leaked into rendered sensitive notification (value omitted)")
		}
	}
}
