// Package commandtest supplies operation fixtures shared by the command and schedule tests.
package commandtest

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// LinuxExecutor gives an existing endpoint, policy and live session the
// evidence required for a direct Linux formula upgrade.
func LinuxExecutor(t *testing.T, h *testdb.Harness, device, session, formula string) {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	readers := deviceauthv2.LinuxFormulaReaderCapabilitiesV11()
	digest, err := deviceauthv2.ReaderCapabilitySetDigestV11(readers)
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, device)
	exec(`UPDATE device_authentication_challenges SET reader_capabilities=$2,consumed_at=now()
 WHERE id=(SELECT authentication_challenge_id FROM device_sessions WHERE id=$1)`, session, readers)
	exec(`UPDATE device_sessions SET reader_capabilities=$2 WHERE id=$1`, session, readers)
	exec(`UPDATE policy_effective_bundles SET reader_capability_set_digest=decode($2,'hex') WHERE device_id=$1`, device, digest)
	exec(`WITH observation AS (
 INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,now(),now(),sha256('facts'),'{"hardware":{"architecture":"arm64"}}')
 RETURNING *)
 INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM observation`, device)
	snapshot := uuid.New()
	exec(`INSERT INTO catalogue_availability_baseline_snapshots(id,generator_format,generated_at,source_as_of,payload_digest,freshness_state,complete,activated_at)
 VALUES($1,'test',now(),now(),sha256('snapshot'),'fresh',true,now())`, snapshot)
	exec(`INSERT INTO catalogue_availability_baseline_state VALUES(true,$1,now())`, snapshot)
	exec(`INSERT INTO catalogue_availability_baseline_rows(snapshot_id,package_kind,package_identity,platform,architecture,status,bottle_tag)
 VALUES($1,'formula',$2,'linux','arm64','bottle','arm64_linux')`, snapshot, formula)
}
