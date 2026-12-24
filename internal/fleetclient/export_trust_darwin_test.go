//go:build darwin && cgo

package fleetclient

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExportRefusesAllowACL(t *testing.T) {
	parent := t.TempDir()
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal(err)
	}
	request := fixture(t)
	bundle, err := Validate(request)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/chmod", "+a", "everyone allow add_file,add_subdirectory,delete_child", parent) // #nosec G204 -- fixed executable and fixture-only ACL arguments.
	if output, e := command.CombinedOutput(); e != nil {
		t.Fatalf("fixture ACL: %v %s", e, output)
	}
	destination := filepath.Join(parent, "export")
	if err = WriteExport(destination, exportResponse(request, bundle.BundleDigest)); err == nil {
		t.Fatal("accepted export under allow ACL")
	}
	if _, err = os.Lstat(destination); !os.IsNotExist(err) {
		t.Fatalf("export created destination before trust refusal: %v", err)
	}
}
