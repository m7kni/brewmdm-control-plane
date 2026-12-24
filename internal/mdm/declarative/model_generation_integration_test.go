package declarative

import "testing"

func TestModelReadersDoNotBorrowEarlierGenerationFacts(t *testing.T) {
	t.Parallel()
	for _, full := range []bool{false, true} {
		t.Run(map[bool]string{false: "retained axes", true: "full report withdrawal"}[full], func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone17,3","device.operating-system.family":"iOS","device.operating-system.version":"26.0"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
			// Model the physical metadata supplied by Authenticate after a wipe while
			// retaining the enrolment UUID and all earlier raw report/fact evidence.
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid(),platform='macos',model_family='Mac',model_identifier='VirtualMac2,1',operating_system='macOS',os_version='26.0' WHERE device_channel_id='declarative-engine'`); err != nil {
				t.Fatal(err)
			}
			report := `{"StatusItems":{"device.model.family":"Mac"},"Errors":[]}`
			if full {
				report = `{"StatusItems":{},"Errors":[],"FullReport":true}`
			}
			if err := serveStatus(ctx, t, engine, id, report); err != nil {
				t.Fatal(err)
			}
			var platform, family, version *string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT platform,model_family,os_version FROM mdm_devices WHERE device_channel_id='declarative-engine'`).Scan(&platform, &family, &version); err != nil {
				t.Fatal(err)
			}
			if platform == nil || *platform != "macos" || family == nil || *family != "Mac" || version == nil || *version != "26.0" {
				t.Fatalf("old model status influenced new physical target: platform=%v family=%v version=%v", platform, family, version)
			}
		})
	}
}
