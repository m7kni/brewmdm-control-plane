package fleetbrewfilesuite

import (
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// An agent credential refreshes a device's inventory with its Owner's
// authority, and every query it queues names its use.
func TestAgentGrantRefreshesInventory(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.MDMInventory = &httpapi.MDMInventoryRoutesConfig{Sessions: kit.sessions, Service: inventory.NewService(kit.pool), ExpectedOrigin: ownerEnrollmentTestOrigin}
	})
	const path = "/api/v1/mdm/inventory-queries"
	enrolment := fleetMetaEnrolment(kit)
	response := kit.bearer(kit.grant.Secret, http.MethodPost, path, `{"enrolmentId":"`+enrolment+`","requestType":"RefreshInventory"}`, "")
	if response.Code != http.StatusAccepted {
		t.Fatalf("refresh = %d %s", response.Code, response.Body)
	}
	use := kit.lastUse("POST " + path)
	var queued, attributed int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*),count(*) FILTER (WHERE command.agent_use_id=$2)
 FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1`, enrolment, use).Scan(&queued, &attributed); err != nil {
		t.Fatal(err)
	}
	if queued < 2 || attributed != queued {
		t.Fatalf("%d queries queued, %d naming the credential's use", queued, attributed)
	}
}
