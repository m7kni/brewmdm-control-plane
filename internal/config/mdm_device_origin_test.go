package config_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func mdmDeviceOriginBase() map[string]string {
	values := validConfiguration()
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "secret://scep/example"
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	return values
}

func TestMDMDeviceOriginAbsentLeavesDeviceURLsOnPublicOrigin(t *testing.T) {
	t.Parallel()
	loaded, err := config.Load(mapLookup(mdmDeviceOriginBase()))
	if err != nil || loaded.MDM == nil {
		t.Fatalf("Load() = %#v, %v", loaded.MDM, err)
	}
	if loaded.MDM.DeviceOrigin != "" || loaded.MDMDeviceOrigin() != loaded.PublicOrigin {
		t.Fatalf("absent device origin changed device URLs: device=%q effective=%q public=%q", loaded.MDM.DeviceOrigin, loaded.MDMDeviceOrigin(), loaded.PublicOrigin)
	}
	if (config.Config{PublicOrigin: "https://control.example.test"}).MDMDeviceOrigin() != "https://control.example.test" {
		t.Fatal("MDM-disabled configuration did not fall back to the public origin")
	}
}

func TestMDMDeviceOriginConfiguration(t *testing.T) {
	t.Parallel()
	base := mdmDeviceOriginBase()
	base["BREWMDM_MDM_DEVICE_ORIGIN"] = "https://devices.example.test"
	loaded, err := config.Load(mapLookup(base))
	if err != nil || loaded.MDM == nil || loaded.MDM.DeviceOrigin != "https://devices.example.test" {
		t.Fatalf("Load() MDM device origin = %#v, %v", loaded.MDM, err)
	}
	if loaded.MDMDeviceOrigin() != "https://devices.example.test" || loaded.PublicOrigin != "https://control.example.test" || loaded.WebAuthnRPID != "control.example.test" {
		t.Fatalf("device origin leaked into public identity: effective=%q public=%q rpid=%q", loaded.MDMDeviceOrigin(), loaded.PublicOrigin, loaded.WebAuthnRPID)
	}
	for name, value := range map[string]string{
		"empty":                     "",
		"http":                      "http://devices.example.test",
		"uppercase":                 "https://Devices.example.test",
		"explicit default port":     "https://devices.example.test:443",
		"path":                      "https://devices.example.test/mdm",
		"trailing slash":            "https://devices.example.test/",
		"query":                     "https://devices.example.test?x=1",
		"empty query":               "https://devices.example.test?",
		"userinfo":                  "https://user@devices.example.test",
		"trailing dot":              "https://devices.example.test.",
		"whitespace":                " https://devices.example.test",
		"same as public":            "https://control.example.test",
		"same host as public, port": "https://control.example.test:8443",
		"same as asset":             "https://assets.example.test",
		"IPv6 literal":              "https://[2001:db8::1]",
		"IPv6 zone id":              "https://[fe80::1%25en0]",
		"escaped Unicode hostname":  "https://b%C3%BCcher.example",
		"Unicode hostname":          "https://bücher.example",
		"underscore":                "https://stage_devices.example",
		"contains public host":      "https://control.example.test.devices.example",
		"inside public host":        "https://example.test",
		"contains asset host":       "https://x.assets.example.test",
		"inside asset host":         "https://assets.example",
		"IPv4 literal":              "https://192.0.2.1",
		"same host as asset, port":  "https://assets.example.test:8443",
	} {
		t.Run(name, func(t *testing.T) {
			values := make(map[string]string, len(base))
			for key, current := range base {
				values[key] = current
			}
			values["BREWMDM_MDM_DEVICE_ORIGIN"] = value
			if _, err := config.Load(mapLookup(values)); err == nil {
				t.Fatalf("Load() accepted device origin %q", value)
			}
		})
	}
	withoutMDM := validConfiguration()
	withoutMDM["BREWMDM_MDM_DEVICE_ORIGIN"] = "https://devices.example.test"
	loaded, err = config.Load(mapLookup(withoutMDM))
	if err != nil || loaded.MDMDeviceOrigin() != withoutMDM["BREWMDM_MDM_DEVICE_ORIGIN"] {
		t.Fatalf("device origin did not survive incomplete host setup: %v", err)
	}
}

// The device origin is never a development-authentication origin: dev auth
// still requires a tailnet or loopback public origin, and a public device
// origin beside such a public origin does not relax that.
func TestMDMDeviceOriginDoesNotRelaxDevelopmentAuthenticationOrigin(t *testing.T) {
	t.Parallel()
	values := mdmDeviceOriginBase()
	enableDevAuth(values)
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://control.example-tailnet.ts.net"
	values["BREWMDM_MDM_DEVICE_ORIGIN"] = "https://stage.example"
	loaded, err := config.Load(mapLookup(values))
	if err != nil || !loaded.DevAuthEnabled || loaded.PublicOrigin != "https://control.example-tailnet.ts.net" || loaded.MDMDeviceOrigin() != "https://stage.example" {
		t.Fatalf("tailnet public origin with public device origin: devAuth=%t public=%q device=%q err=%v", loaded.DevAuthEnabled, loaded.PublicOrigin, loaded.MDMDeviceOrigin(), err)
	}
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://stage.example"
	values["BREWMDM_MDM_DEVICE_ORIGIN"] = "https://devices.stage.example"
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() accepted development authentication with a non-tailnet public origin")
	}
}
