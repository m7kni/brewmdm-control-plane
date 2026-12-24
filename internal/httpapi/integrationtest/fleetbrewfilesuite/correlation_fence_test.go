package fleetbrewfilesuite

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestMountedCorrelationUnbindEndpointFence(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.withGroups(config)
		service, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: layercompose.NewAuthoring(kit.pool, nil, nil), Correlation: service, Control: layercompose.NewControlWriter(kit.pool), ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 16, PageItems: 100}
	})
	endpoint, channel := kit.device(), k1LayerChannel(kit)
	if _, err := kit.pool.Exec(kit.ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/device-correlations/" + channel + "/resolutions"
	key := uuid.NewString()
	unbind := func() int { return kit.console("POST", path, `{"agentDeviceId":null}`, key).Code }
	before := kit.snapshot("mdm_agent_device_correlations", "mdm_correlation_resolutions", "mdm_layer_triggers")
	holder, err := kit.pool.Begin(kit.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(kit.ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	if code := unbind(); code != 503 {
		t.Fatalf("contested unbind HTTP %d", code)
	}
	kit.unchanged(before)
	if err := holder.Commit(kit.ctx); err != nil {
		t.Fatal(err)
	}
	if code := unbind(); code != 200 {
		t.Fatalf("retry HTTP %d", code)
	}
	var cleared bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT status='uncorrelated' AND agent_device_id IS NULL FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&cleared); err != nil || !cleared {
		t.Fatalf("committed unbind %v: %v", cleared, err)
	}
}
