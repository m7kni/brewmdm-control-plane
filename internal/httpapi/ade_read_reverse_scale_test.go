package httpapi

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
)

// Ordinary reverse panels must project only their candidates, not every ADE
// serial or every MDM/agent tuple in the fleet. Poisoned unrelated provider
// documents make accidental projection fail independently of timing/load.
func TestADEReadHTTPReverseSparseFleet(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register("ACTIVE")
	enrolment, _ := f.lineage("ACTIVE", "private-active-channel", "active")
	endpoint := f.reverseEndpoint("ACTIVE", "Macmini9,1", "macOS", "27.0")
	paths := []string{"/api/v1/mdm/enrolments/" + enrolment.String() + "/ade", "/api/v1/devices/" + endpoint.String() + "/ade"}
	check := func(t *testing.T, path string, want int) {
		t.Helper()
		w := f.get(path)
		var p aderead.Page
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil {
			t.Fatalf("reverse GET %s = %d %s", path, w.Code, w.Body)
		}
		if len(p.Devices) != want || p.NextCursor != nil {
			t.Fatalf("reverse page = %+v, want %d", p, want)
		}
		if want == 1 && (p.Devices[0].Serial != "ACTIVE" || p.Devices[0].Enrollment.Active == nil || p.Devices[0].Enrollment.Active.Agent.DeviceID == nil || *p.Devices[0].Enrollment.Active.Agent.DeviceID != endpoint.String()) {
			t.Fatalf("wrong reverse attribution: %+v", p)
		}
	}
	f.exec(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES('read-server','A-UNRELATED','{}',0,0,false)`)
	t.Run("unrelated provider documents are not projected", func(t *testing.T) {
		for _, path := range paths {
			t.Run(path, func(t *testing.T) { check(t, path, 1) })
		}
	})
	// Larger than the unchanged fleet bound, on all three input axes. Unrelated
	// tuple rows must not overflow a sparse panel. A real whole-fleet list still
	// has its original pagination; this does not relax reverse candidate limits.
	f.exec(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) SELECT 'read-server','A-NOISE-'||n,'{}',0,0,false FROM generate_series(1,10001) n`)
	f.exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) SELECT 'noise-channel-'||n,'noise-serial-'||n,'Macmini9,1','macOS','27.0' FROM generate_series(1,10001) n`)
	f.exec(`WITH endpoints AS (INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) SELECT gen_random_uuid(),'noise-'||n,'test','active',clock_timestamp(),$1,'macos','/opt/homebrew' FROM generate_series(1,10001) n RETURNING id,name), observations AS (INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) SELECT gen_random_uuid(),id,clock_timestamp(),clock_timestamp(),sha256(name::bytea),jsonb_build_object('hardware',jsonb_build_object('serialNumber',name,'modelIdentifier','Macmini9,1'),'operatingSystem',jsonb_build_object('name','macOS','version','27.0')) FROM endpoints RETURNING id,device_id,collected_at,accepted_at) INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM observations`, f.session.UserID)
	t.Run("fleet above bound retains sparse matches", func(t *testing.T) {
		for _, path := range paths {
			t.Run(path, func(t *testing.T) { check(t, path, 1) })
		}
	})
	t.Run("no ADE lineage is a successful empty reverse", func(t *testing.T) {
		other := f.reverseEndpoint("UNLINKED", "Macmini9,1", "macOS", "27.0")
		check(t, "/api/v1/devices/"+other.String()+"/ade", 0)
	})
	// Retained verified/explicit state is not permission to donate a tuple field.
	f.exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'private-active-channel',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, bytes.Repeat([]byte{0x45}, 32))
	for _, tc := range []struct{ name, sql string }{
		{"missing MDM serial", `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id='private-active-channel'`},
		{"different model", `UPDATE mdm_devices SET model_identifier='OtherModel' WHERE device_channel_id='private-active-channel'`},
		{"different OS", `UPDATE mdm_devices SET operating_system='otherOS' WHERE device_channel_id='private-active-channel'`},
		{"different version", `UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id='private-active-channel'`},
	} {
		t.Run(tc.name, func(t *testing.T) { f.exec(tc.sql); check(t, paths[1], 0) })
		f.exec(`UPDATE mdm_devices SET serial_number='ACTIVE',model_identifier='Macmini9,1',operating_system='macOS',os_version='27.0' WHERE device_channel_id='private-active-channel'`)
	}
	t.Run("duplicate MDM tuple is ambiguous", func(t *testing.T) {
		f.exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('duplicate-channel',' active ','Macmini9,1','MACOS','27.0')`)
		check(t, paths[1], 0)
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		age, err := osAssignmentAge()
		if err != nil {
			t.Fatal(err)
		}
		small, err := aderead.NewService(f.h.ApplicationPool(), limits, 1, age)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = small.ForDevice(f.ctx, f.session, endpoint.String()); err != aderead.ErrUnavailable { //nolint:errorlint // The bound must fail with the exact unwrapped sentinel.
			t.Fatalf("matching tuple overflow was relaxed: %v", err)
		}
		f.exec(`UPDATE mdm_devices SET serial_number='UNRELATED-DUPLICATE' WHERE device_channel_id='duplicate-channel'`)
	})
	t.Run("duplicate agent report preserves the verified endpoint", func(t *testing.T) {
		other := f.reverseEndpoint(" active ", "Macmini9,1", "MACOS", "27.0")
		check(t, paths[1], 1)
		check(t, "/api/v1/devices/"+other.String()+"/ade", 0)
		f.exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, other)
	})
	t.Run("exact candidate still requires current lineage", func(t *testing.T) {
		f.exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='private-active-channel'`)
		check(t, paths[1], 0)
		// Historical enrolment reverse keeps its record despite failed qualification.
		w := f.get(paths[0])
		var p aderead.Page
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Devices) != 1 || p.Devices[0].Enrollment.Active != nil {
			t.Fatalf("unproven enrolment reverse=%d %s", w.Code, w.Body)
		}
	})
}

func (f *adeReadFixture) reverseEndpoint(serial, model, os, version string) uuid.UUID {
	f.t.Helper()
	endpoint, observation := uuid.New(), uuid.New()
	facts, err := json.Marshal(map[string]any{"hardware": map[string]string{"serialNumber": serial, "modelIdentifier": model}, "operatingSystem": map[string]string{"name": os, "version": version}})
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$3,'test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, f.session.UserID, "reverse-"+endpoint.String())
	f.exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,$4)`, observation, endpoint, bytes.Repeat([]byte{0x44}, 32), facts)
	f.exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, endpoint, observation)
	return endpoint
}
