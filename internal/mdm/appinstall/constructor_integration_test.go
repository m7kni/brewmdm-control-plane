package appinstall_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
)

func TestNewServiceRequiresCanonicalManifestOrigin(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	for _, origin := range []string{
		"https://console.example.test/prefix",
		"https://console.example.test/",
		"https://console.example.test/%2f",
		"https://console.example.test//",
		"https://console.example.test?",
		"https://console.example.test:443",
		"https://Console.example.test",
	} {
		t.Run(origin, func(t *testing.T) {
			service, err := appinstall.NewService(f.h.ApplicationPool(), origin)
			if !errors.Is(err, appinstall.ErrInvalidDelivery) || service != nil {
				t.Fatalf("NewService(%q) = %v, %v; want nil, ErrInvalidDelivery", origin, service, err)
			}
		})
	}
	for _, origin := range []string{"https://console.example.test", "https://devices.example.test:8443"} {
		t.Run(origin, func(t *testing.T) {
			service, err := appinstall.NewService(f.h.ApplicationPool(), origin)
			if err != nil {
				t.Fatal(err)
			}
			delivery, err := service.Create(f.ctx, f.session, f.input)
			if err != nil {
				t.Fatal(err)
			}
			prefix := origin + "/mdm/v1/applications/"
			if !strings.HasPrefix(delivery.ManifestURL, prefix) || !strings.HasSuffix(delivery.ManifestURL, "/manifest") {
				t.Fatalf("noncanonical manifest URL: %q", delivery.ManifestURL)
			}
			manifestID := strings.TrimSuffix(strings.TrimPrefix(delivery.ManifestURL, prefix), "/manifest")
			got, err := service.Manifest(f.ctx, manifestID)
			want, manifestErr := f.input.Package.Manifest(f.input.BundleIdentifier, f.input.ExpectedVersion)
			if err != nil || manifestErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("immutable manifest differs: %v %v", err, manifestErr)
			}
		})
	}
}
