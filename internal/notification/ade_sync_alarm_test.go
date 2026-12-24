package notification

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestADESyncFailureAlarmRendersClosedMetadata(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	id := uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at,completed_at,succeeded) SELECT $1,'constructed-private-server',at,at,false FROM (SELECT clock_timestamp() AS at) now`, id); err != nil {
		t.Fatal(err)
	}
	dispatcher := &Dispatcher{pool: h.ApplicationPool(), publicOrigin: "https://control.example.invalid"}
	presentation, data, err := dispatcher.notificationMessageData(ctx, MDMADEDeviceSyncFailed, id)
	if err != nil {
		t.Fatal(err)
	}
	html, text, err := emailtmpl.Render(presentation.Template, data)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{html, text} {
		if !strings.Contains(body, "ADE device sync failed") || !strings.Contains(body, "https://control.example.invalid/settings/governance") {
			t.Fatal("alarm lacks condition or reachable health entry")
		}
		if strings.Contains(body, "constructed-private-server") || strings.Contains(body, "credential_version") || strings.Contains(body, "cursor") {
			t.Fatal("alarm leaked custody metadata")
		}
	}
	if _, _, err := dispatcher.notificationMessageData(ctx, MDMADEDeviceSyncFailed, uuid.New()); err == nil {
		t.Fatal("missing source manufactured a failure alarm")
	}
}
