package schema_test

import (
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestCataloguePackagePresentationIconLimit(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	fpApply(ctx, t, h, currentSchemaCached(t))
	actor := uuid.New()
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	limit := adminapi.CataloguePresentationLimitsV1().IconPNGBytes
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `INSERT INTO catalogue_package_presentation(package_kind,package_identity,icon_png,updated_by_user_id,updated_at)
        VALUES ('formula','fixture',$1,$2,clock_timestamp())`, make([]byte, limit), actor)
	_, err := app.Exec(ctx, `UPDATE catalogue_package_presentation SET icon_png=$1 WHERE package_kind='formula' AND package_identity='fixture'`, make([]byte, limit+1))
	wantCode(t, "oversized catalogue icon", err, "23514")
}
