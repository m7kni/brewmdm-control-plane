package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// The bytes remain redacted and immutable. Only the in-memory transport envelope
// is synthetic; it does not reconstruct any captured identity or status value.
func recordedIOSFields(t *testing.T, name string) map[string]any {
	t.Helper()
	manifest, err := os.ReadFile("testdata/recorded-ios/provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(manifest); hex.EncodeToString(got[:]) != "30020eec7c88a2566b43025d7407b9d665f6a499426acf6454c5f90afc5b7dcd" {
		t.Fatal("owner handoff provenance changed")
	}
	var provenance struct {
		Files map[string]struct {
			SHA256       string   `json:"sha256"`
			RedactedKeys []string `json:"redactedKeys"`
		} `json:"files"`
	}
	if err := json.Unmarshal(manifest, &provenance); err != nil {
		t.Fatal(err)
	}
	entry, ok := provenance.Files[name]
	if !ok {
		t.Fatalf("fixture %s absent from provenance", name)
	}
	var raw []byte
	switch name {
	case "authenticate.plist":
		raw, err = os.ReadFile("testdata/recorded-ios/authenticate.plist")
	case "device-information.plist":
		raw, err = os.ReadFile("testdata/recorded-ios/device-information.plist")
	default:
		t.Fatalf("unsupported recorded fixture %q", name)
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != entry.SHA256 {
		t.Fatal("recorded plist differs from owner handoff")
	}
	var fields map[string]any
	if err := plist.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	redacted := map[string]bool{}
	for _, path := range entry.RedactedKeys {
		redacted[path] = true
	}
	seen := map[string]bool{}
	var visit func(any, string, string)
	visit = func(value any, path, key string) {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				visit(child, path+"/"+key, key)
			}
		case []any:
			for _, child := range value {
				visit(child, path+"/[]", "")
			}
		case string:
			switch key {
			case "ProductName", "OSVersion", "BuildVersion", "Model", "MessageType":
				if redacted[path] {
					t.Fatalf("clear field marked redacted: %s", path)
				}
			default:
				tag, ok := strings.CutPrefix(value, "hmac-sha256:")
				decoded, err := hex.DecodeString(tag)
				if !ok || err != nil || len(decoded) != sha256.Size || !redacted[path] {
					t.Fatalf("unqualified string at %s", path)
				}
				seen[path] = true
			}
		case bool: // Nonsensitive typed booleans are retained by capture, not strings.
		default:
			t.Fatalf("unexpected recorded scalar at %s", path)
		}
	}
	visit(fields, "", "")
	if len(seen) != len(redacted) {
		t.Fatal("redaction paths differ from provenance")
	}
	return fields
}

func exerciseRecordedIOSPair(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	t.Run("unchanged-mac-fixture", func(t *testing.T) {
		raw, err := os.ReadFile("../command/testdata/results/inline-device-info.xml")
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		if hex.EncodeToString(digest[:]) != "585615ff06def63827885de9672fd5eeabe611eb7949aa7b6bc93b1a4133e9ee" {
			t.Fatal("existing Mac fixture changed")
		}
		var fields map[string]any
		if err := plist.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		// Synthetic transport context only; the existing Mac payload stays intact.
		channel, id, enrolment := "synthetic-unchanged-mac", uuid.NewString(), uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'synthetic-topic','synthetic-magic','aa')`, enrolment, channel); err != nil {
			t.Fatal(err)
		}
		queue := command.NewPostgresQueue(h.ApplicationPool())
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: "DeviceInformation", Raw: []byte("synthetic queued command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("send Mac DeviceInformation: %+v %v", reply, err)
		}
		fields["UDID"], fields["CommandUUID"] = channel, id
		fields["QueryResponses"].(map[string]any)["UDID"] = channel
		raw, err = plist.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}); err != nil {
			t.Fatal(err)
		}
		var system, version, platform, family, enrollment string
		var supervised, ade bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT operating_system,os_version,platform,model_family,enrollment,supervised,ade FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolment).Scan(&system, &version, &platform, &family, &enrollment, &supervised, &ade); err != nil {
			t.Fatal(err)
		}
		if system != "macOS" || version != "26.6.2" || platform != "macos" || family != "Mac" || enrollment != "supervised" || !supervised || ade {
			t.Fatalf("unchanged Mac target=%s/%s/%s/%s enrollment=%s supervised=%v ade=%v", system, version, platform, family, enrollment, supervised, ade)
		}
		t.Logf("unchanged Mac target=%s/%s/%s/%s enrollment=%s supervised=%v ade=%v", system, version, platform, family, enrollment, supervised, ade)
	})
	for _, tc := range []struct{ name, product, system, platform, family string }{
		{"recorded", "", "iOS", "ios", "iPhone"},
		// Mutate platform evidence, not the production decoder. The same assertion
		// must observe a Mac, proving it isn't satisfied by a preseeded iOS row.
		{"wrong-platform-control", "VirtualMac2,1", "macOS", "macos", "Mac"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authenticate := recordedIOSFields(t, "authenticate.plist")
			information := recordedIOSFields(t, "device-information.plist")
			channel := "synthetic-recorded-pair-" + tc.name
			authenticate["UDID"] = channel
			raw, err := plist.Marshal(authenticate)
			if err != nil {
				t.Fatal(err)
			}
			var message mdm.Authenticate
			if err := plist.Unmarshal(raw, &message); err != nil {
				t.Fatal(err)
			}
			message.Raw = raw
			if err := NewPostgresService(h.ApplicationPool(), nil).AuthenticateWithCertificate(ctx, &x509.Certificate{Raw: []byte("synthetic recorded-pair certificate " + tc.name)}, &message); err != nil {
				t.Fatal(err)
			}
			enrolment := uuid.New()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'synthetic-topic','synthetic-magic','aa')`, enrolment, channel); err != nil {
				t.Fatal(err)
			}
			assertTarget := func(stage string) {
				t.Helper()
				var system, version, platform, family, enrollment string
				var ade bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT operating_system,os_version,platform,model_family,enrollment,ade FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolment).Scan(&system, &version, &platform, &family, &enrollment, &ade); err != nil {
					t.Fatal(err)
				}
				wantSystem, wantPlatform, wantFamily := "iOS", "ios", "iPhone"
				if stage == "DeviceInformation" {
					wantSystem, wantPlatform, wantFamily = tc.system, tc.platform, tc.family
				}
				if system != wantSystem || version != "27.0.1" || platform != wantPlatform || family != wantFamily || enrollment != "device" || ade {
					t.Fatalf("%s target=%s/%s/%s/%s enrollment=%s ade=%v; want %s/%s/%s", stage, system, version, platform, family, enrollment, ade, wantSystem, wantPlatform, wantFamily)
				}
				t.Logf("%s target=%s/%s/%s/%s enrollment=%s ade=%v", stage, system, version, platform, family, enrollment, ade)
			}
			assertTarget("Authenticate")
			queue := command.NewPostgresQueue(h.ApplicationPool())
			id := uuid.NewString()
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: enrolment, UUID: id, RequestType: "DeviceInformation", Raw: []byte("synthetic queued command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != id {
				t.Fatalf("send DeviceInformation: %+v %v", reply, err)
			}
			information["UDID"], information["CommandUUID"], information["Status"] = channel, id, "Acknowledged"
			if tc.product != "" {
				information["QueryResponses"].(map[string]any)["ProductName"] = tc.product
			}
			raw, err = plist.Marshal(information)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: id, Status: "Acknowledged", Raw: raw}); err != nil {
				t.Fatal(err)
			}
			assertTarget("DeviceInformation")
			var supervised bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&supervised); err != nil || supervised {
				t.Fatalf("observed unsupervised axis=%v err=%v", supervised, err)
			}
			var witnessed bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_os_observations o JOIN mdm_devices d USING(device_channel_id) JOIN mdm_commands c ON c.id=o.source_id WHERE d.device_channel_id=$1 AND o.authentication_generation=d.authentication_generation AND o.os_version='27.0.1' AND o.source_kind='device_information' AND c.command_uuid=$2)`, channel, id).Scan(&witnessed); err != nil || !witnessed {
				t.Fatalf("matched current-generation DeviceInformation witness=%v err=%v", witnessed, err)
			}
		})
	}
}
