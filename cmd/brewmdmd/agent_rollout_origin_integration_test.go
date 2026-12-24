package main

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// An instance keeps the agent origin it first served. One that added a device
// origin later still serves its agents from the public origin, and the device
// host refuses their routes, so the profile must name the stored origin.
func TestAgentRolloutProfileNamesTheBoundAgentOrigin(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first        config.Config
		origin       string
		withApproval bool
	}{
		{"device origin from the first start", config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{DeviceOrigin: splitDeviceOrigin}}, splitDeviceOrigin, true},
		{"device origin added later", config.Config{PublicOrigin: firstOwnerOrigin}, firstOwnerOrigin, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFreshMacFixture(t)
			if err := appschema.BindPublicOrigin(f.ctx, f.h.MigrationPool(), firstOwnerOrigin); err != nil {
				t.Fatal(err)
			}
			if _, err := selectServingAgentOrigin(f.ctx, f.h.MigrationPool(), tc.first, nil); err != nil {
				t.Fatal(err)
			}

			// This start has the device origin configured in both cases.
			values := servingEnvironment("https://issuer.example.test")
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
			values["BREWMDM_MDM_DEVICE_ORIGIN"] = splitDeviceOrigin
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = recoveryFixtureKey(0x23)
			process, err := config.LoadOperational(environmentLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			service, err := newAgentRolloutService(process, f.h.ApplicationPool())
			if err != nil {
				t.Fatal(err)
			}
			route := withAgentRolloutMaterialiser(nil, service)[0]
			rollout := rolloutFixture{f, service, route, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithSecretMaterialiser(route)}
			check := func(profile string, settings map[string]any) {
				t.Helper()
				approval, named := settings["approvalOrigin"]
				if settings["origin"] != tc.origin || named != tc.withApproval || (named && approval != firstOwnerOrigin) {
					t.Errorf("%s profile: origin %v, approval origin %v; want agents sent to %s", profile, settings["origin"], approval, tc.origin)
				}
			}

			mac := rollout.seedMac(t, true, true)
			rollout.installAgent(t, mac)
			rollout.sweep(t)
			queued := rollout.only(t, mac, "queued", "")
			reply, err := rollout.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.UUID != queued.command.String() {
				t.Fatalf("reply = %+v, %v; want the enrolment profile", reply.Command, err)
			}
			_, settings := enrolmentSettings(t, reply.Body)
			if settings["token"] == nil {
				t.Fatal("the enrolment profile carries no token")
			}
			check("enrolment", settings)

			// The profile that takes the token's place keeps the same settings.
			rollout.exec(t, `UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason='expired',settled_at=clock_timestamp() WHERE id=$1`, queued.id)
			rollout.sweep(t)
			var raw []byte
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT c.raw_payload FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id
 WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile' AND c.id<>$2`, mac.enrolment, queued.command).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			_, settings = enrolmentSettings(t, raw)
			if settings["token"] != nil {
				t.Fatal("the replacement profile carries a token")
			}
			check("replacement", settings)
		})
	}
}
