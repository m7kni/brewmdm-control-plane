package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestMDMCustomerBearerRequiresPrivateBoundedFile(t *testing.T) {
	if _, err := (mdmCustomerBearer{}).Bearer(context.Background()); err == nil {
		t.Fatal("absent credential accepted")
	}
	path := filepath.Join(t.TempDir(), "credential")
	// #nosec G306 -- deliberate public-file negative control in a private test directory.
	if err := os.WriteFile(path, []byte("private test credential"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := (mdmCustomerBearer{path}).Bearer(context.Background()); err == nil {
		t.Fatal("public credential file accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	value, err := (mdmCustomerBearer{path}).Bearer(context.Background())
	if err != nil || value != "private test credential" {
		t.Fatal("private credential unavailable")
	}
	if err := os.WriteFile(path, make([]byte, 513), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (mdmCustomerBearer{path}).Bearer(context.Background()); err == nil {
		t.Fatal("oversized credential accepted")
	}
}

func TestMDMDeclarationConsoleRuntimeRequiresExplicitMDMDependencies(t *testing.T) {
	if runtime, err := newMDMDeclarationConsoleRuntime(config.Config{}, nil, nil, nil, nil); err != nil || runtime != nil {
		t.Fatalf("disabled MDM runtime = %#v, %v; want nil config without an error", runtime, err)
	}
	if runtime, err := newMDMDeclarationConsoleRuntime(config.Config{MDM: &config.MDMConfig{}}, nil, nil, nil, nil); err == nil || runtime != nil {
		t.Fatalf("incomplete MDM runtime = %#v, %v; want dependency error", runtime, err)
	}
	runtime, err := newMDMDeclarationConsoleRuntime(config.Config{MDM: &config.MDMConfig{}, PublicOrigin: "https://control.example.test"}, &pgxpool.Pool{}, &auth.Store{}, nil, nil)
	if err != nil || runtime == nil || runtime.Authority == nil || runtime.Service == nil || runtime.Sessions == nil || runtime.ExpectedOrigin != "https://control.example.test" {
		t.Fatalf("configured MDM runtime = %#v, %v; want wired authority, service, sessions and origin", runtime, err)
	}
}
