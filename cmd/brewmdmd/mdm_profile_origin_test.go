package main

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestProfileRoutingConfigUsesConfiguredAssetOrigin(t *testing.T) {
	if got := profileRoutingConfig(config.Config{}); got.ProfileOrigin != "" || got.ProfileHostReady {
		t.Fatalf("routing without MDM = %#v", got)
	}
	for _, origin := range []string{"https://assets.example.test", "https://assets.example.invalid"} {
		got := profileRoutingConfig(config.Config{MDM: &config.MDMConfig{AssetOrigin: origin}})
		want := profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: origin}
		if got.ProfileOrigin != want.ProfileOrigin || got.ProfileHostReady != want.ProfileHostReady || got.DeclarativeEnabled != want.DeclarativeEnabled {
			t.Fatalf("routing for %s = %#v", origin, got)
		}
		if got.PatcherSendAllowed == nil {
			t.Fatal("no patcher preferences could be sent: the server does not ask the rollout")
		}
	}
}
