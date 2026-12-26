package export

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// An export that names an erased device is never served. Erasure removes the
// content, so this leaves it in place to check that the download refuses it.
func TestExportNamingAnErasedDeviceIsNotServed(t *testing.T) {
	ctx := context.Background()
	harness := startExportSchema(t)
	db := harness.ApplicationPool()
	actor, device := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'erased later','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, device, actor); err != nil {
		t.Fatal(err)
	}
	// One byte parts, so that the artifact has many.
	service, err := NewService(db, WithLimits(adminapi.ExportLimits{PartBytes: 1, ArtifactBytes: 1 << 20}))
	if err != nil {
		t.Fatal(err)
	}
	job, err := service.Create(ctx, actor.String(), "named-then-erased", Devices)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Open(ctx, actor.String(), job.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	content(t, artifact)

	var now time.Time
	if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	entry, err := audit.NewDeviceErased(actor, device, "", now.UTC())
	if err != nil {
		t.Fatal(err)
	}
	err = withTx(ctx, db, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "csv"} {
		if _, err := service.Open(ctx, actor.String(), job.ID, format); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s export naming an erased device: %v, want ErrNotFound", format, err)
		}
	}
}
