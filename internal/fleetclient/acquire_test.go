package fleetclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

func swapHooks(t *testing.T, target, outside string) rootHooks {
	t.Helper()
	backup := target + "-retained"
	swapped := false
	boundary := ""
	return rootHooks{beforeOpen: func(name string) {
		if name != target && !strings.HasPrefix(name, target+string(os.PathSeparator)) {
			return
		}
		if err := os.Rename(target, backup); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, target); err != nil {
			t.Fatal(err)
		}
		swapped = true
		boundary = name
	}, afterOpen: func(name string) {
		if name != boundary || !swapped {
			return
		}
		// Retain the temporary link as evidence; do not remove another path.
		if err := os.Rename(target, target+"-attack-link"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(backup, target); err != nil {
			t.Fatal(err)
		}
	}}
}
func TestReadAcquisitionSwapBack(t *testing.T) {
	for _, ancestor := range []bool{false, true} {
		t.Run(map[bool]string{false: "root", true: "ancestor"}[ancestor], func(t *testing.T) {
			input := fixture(t)
			tree := materialise(t, input)
			outside := materialise(t, input)
			target := tree
			if ancestor {
				parent := filepath.Join(tree, "parent")
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(tree, "fleet.json"), filepath.Join(parent, "fleet.json")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(filepath.Join(tree, "resources"), filepath.Join(parent, "resources")); err != nil {
					t.Fatal(err)
				}
				// Replacing this parent changes the root path's ancestry.
				tree = parent
				target = filepath.Dir(parent)
				mirror := filepath.Join(outside, "parent")
				if err := os.Mkdir(mirror, 0700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"fleet.json", "resources"} {
					if err := os.Rename(filepath.Join(outside, name), filepath.Join(mirror, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, _, err := readTree(tree, swapHooks(t, target, outside)); err == nil {
				t.Fatal("accepted bytes through swapped acquisition")
			}
		})
	}
}
func TestExportAcquisitionSwapBack(t *testing.T) {
	request := fixture(t)
	bundle, err := Validate(request)
	if err != nil {
		t.Fatal(err)
	}
	response := fleetconfig.ExportResponse{APIVersion: fleetconfig.APIVersion, BundleDigest: bundle.BundleDigest, Root: request.Root, Files: request.Files}
	for _, ancestor := range []bool{false, true} {
		t.Run(map[bool]string{false: "root", true: "ancestor"}[ancestor], func(t *testing.T) {
			parent := t.TempDir()
			parent, err = filepath.EvalSymlinks(parent)
			if err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			outside, err = filepath.EvalSymlinks(outside)
			if err != nil {
				t.Fatal(err)
			}
			tree := filepath.Join(parent, "export")
			target := tree
			if ancestor {
				target = parent
				if err = os.Mkdir(filepath.Join(outside, "export"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = writeExport(tree, response, swapHooks(t, target, outside))
			if err == nil {
				t.Error("accepted swapped export acquisition")
			}
			out := outside
			if ancestor {
				out = filepath.Join(outside, "export")
			}
			entries, e := os.ReadDir(out)
			if e != nil {
				t.Fatal(e)
			}
			if len(entries) != 0 {
				t.Fatal("export wrote through outside root")
			}
		})
	}
}

func exportResponse(request fleetconfig.PlanRequest, digest string) fleetconfig.ExportResponse {
	return fleetconfig.ExportResponse{APIVersion: fleetconfig.APIVersion, BundleDigest: digest, Root: request.Root, Files: request.Files}
}
func TestValidExportPinnedTree(t *testing.T) {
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
	destination := filepath.Join(parent, "export")
	if err = WriteExport(destination, exportResponse(request, bundle.BundleDigest)); err != nil {
		t.Fatal(err)
	}
	got, _, err := ReadTree(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != request.Root || len(got.Files) != len(request.Files) || got.Files[0] != request.Files[0] {
		t.Fatal("pinned export changed exact bytes")
	}
}

func TestExportRejectsFilesystemRootBeforeCreation(t *testing.T) {
	if acquired, err := acquireTree(string(os.PathSeparator), true, rootHooks{}); err == nil {
		acquired.close()
		t.Fatal("accepted existing filesystem root as new export directory")
	}
}

func TestAcquiredTreeAllowsUnrelatedAncestorEntries(t *testing.T) {
	input := fixture(t)
	tree := materialise(t, input)
	hooks := rootHooks{afterOpen: func(name string) {
		if name == tree {
			sibling := filepath.Join(filepath.Dir(tree), "unrelated-created-during-read")
			if err := os.WriteFile(sibling, []byte("unrelated"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}}
	_, bundle, err := readTree(tree, hooks)
	if err != nil || bundle.Fleet.SourceRevision != revision {
		t.Fatalf("unrelated ancestor entry invalidated pinned tree: %v", err)
	}
}
