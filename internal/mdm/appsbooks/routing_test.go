package appsbooks

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"testing"
)

func TestPlatformRoutingAndNoOwnershipFallback(t *testing.T) {
	for _, tc := range []struct {
		os, version string
		kind        DeliveryKind
		want        Route
	}{
		{"iOS", "17.1", ManagedApp, InstallApplication},
		{"iOS", "17.2", ManagedApp, AppDeclaration},
		{"iPadOS", "17.2", ManagedApp, AppDeclaration},
		{"macOS", "15.7", ManagedApp, InstallApplication},
		{"macOS", "26.0", ManagedApp, AppDeclaration},
		{"macOS", "15.7", Package, InstallEnterpriseApplication},
		{"macOS", "26.0", Package, PackageDeclaration},
	} {
		t.Run(tc.os+tc.version+string(tc.kind), func(t *testing.T) {
			os := tc.os
			if os == "iPadOS" {
				os = "iOS"
			}
			family, platform := "Mac", "macos"
			if os == "iOS" {
				platform = "ios"
				family = "iPhone"
				if tc.os == "iPadOS" {
					family = "iPad"
				}
			}
			target := schema.Target{Platform: platform, ModelFamily: family, OS: os, OSVersion: tc.version, Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
			route, err := SelectRoute(target, tc.kind, true, true, true, false)
			if err != nil || route != tc.want {
				t.Fatalf("route=%q err=%v want=%q", route, err, tc.want)
			}
			if _, err := SelectRoute(target, tc.kind, false, false, false, true); err == nil {
				t.Fatal("confirmed ownership fell back to imperative")
			}
		})
	}
}
