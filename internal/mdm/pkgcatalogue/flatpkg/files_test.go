package flatpkg_test

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

const directory = 0o040755

func filesPackage(entries ...flatpkgtest.PayloadEntry) flatpkgtest.Package {
	p := flatpkgtest.Default()
	p.OmitBundle, p.Payload = true, flatpkgtest.FilesPayload(entries...)
	return p
}

func validEntries() []flatpkgtest.PayloadEntry {
	return []flatpkgtest.PayloadEntry{
		{Name: ".", Mode: directory},
		{Name: "./Library", Mode: directory},
		{Name: "./Library/Example", Mode: directory},
		{Name: "./Library/Example/run.sh", Mode: 0o755, Data: []byte("# inert\n")},
		{Name: "./Library/Example/label.sh", Mode: 0o644, Data: []byte("# inert label\n")},
	}
}

func verifyFiles(t *testing.T, p flatpkgtest.Package) (flatpkg.Verdict, []flatpkg.PackagedFile, error) {
	t.Helper()
	a := defaultAuthority(t)
	raw, _ := build(t, a, p)
	return flatpkg.VerifyFiles(bytes.NewReader(raw), int64(len(raw)), a.Policy(), time.Now())
}

func TestVerifyFilesReportsEveryInstalledFile(t *testing.T) {
	for name, product := range map[string]bool{"component": false, "product archive": true} {
		t.Run(name, func(t *testing.T) {
			p := filesPackage(validEntries()...)
			p.Product = product
			verdict, files, err := verifyFiles(t, p)
			if err != nil {
				t.Fatal(err)
			}
			if verdict.InstallerIdentifier != p.Identifier || verdict.InstallerVersion != p.Version || verdict.SignerTeamID != flatpkgtest.DefaultTeam || verdict.TargetVersion != "" {
				t.Fatalf("verdict = %+v", verdict)
			}
			want := []flatpkg.PackagedFile{
				{Path: "/Library/Example/run.sh", Size: 8, SHA256: sha256.Sum256([]byte("# inert\n")), Mode: 0o755},
				{Path: "/Library/Example/label.sh", Size: 14, SHA256: sha256.Sum256([]byte("# inert label\n")), Mode: 0o644},
			}
			if !slices.Equal(files, want) {
				t.Fatalf("files = %+v, want %+v", files, want)
			}
		})
	}
}

func TestVerifyFilesRefusesAnythingBeyondPlainFiles(t *testing.T) {
	with := func(extra ...flatpkgtest.PayloadEntry) flatpkgtest.Package {
		return filesPackage(append(validEntries(), extra...)...)
	}
	script, bundle, plain := with(), with(), with()
	script.Files = []flatpkgtest.File{{Path: []string{"Scripts"}, Data: []byte("inert")}}
	bundle.OmitBundle = false
	plain.Payload = []byte("not a compressed archive")
	for _, test := range []struct {
		name   string
		pkg    flatpkgtest.Package
		reason string
	}{
		{"install scripts", script, flatpkg.ReasonTarget},
		{"an app bundle", bundle, flatpkg.ReasonTarget},
		{"an unreadable payload", plain, flatpkg.ReasonFormat},
		{"a symbolic link", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/link", Mode: 0o120755, Data: []byte("/etc")}), flatpkg.ReasonTarget},
		{"a device", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/device", Mode: 0o020600}), flatpkg.ReasonTarget},
		{"a set user ID file", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/tool", Mode: 0o4755}), flatpkg.ReasonTarget},
		{"a file others can write", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/open.sh", Mode: 0o666}), flatpkg.ReasonTarget},
		{"a file another user owns", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/owned.sh", Mode: 0o644, UID: 501}), flatpkg.ReasonTarget},
		{"an empty directory", with(flatpkgtest.PayloadEntry{Name: "./Library/Other", Mode: directory}), flatpkg.ReasonTarget},
		{"the same path twice", with(flatpkgtest.PayloadEntry{Name: "./Library/Example/run.sh", Mode: 0o755}), flatpkg.ReasonTarget},
		{"a path outside the install location", with(flatpkgtest.PayloadEntry{Name: "../etc/example", Mode: 0o644}), flatpkg.ReasonFormat},
		{"no files", filesPackage(), flatpkg.ReasonTarget},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, files, err := verifyFiles(t, test.pkg); flatpkg.ReasonOf(err) != test.reason || files != nil {
				t.Fatalf("verify = %v with %d files, want refusal %q", err, len(files), test.reason)
			}
		})
	}
}

func TestVerifyFilesKeepsTheSignatureAndTrustChecks(t *testing.T) {
	a := defaultAuthority(t)
	raw, layout := build(t, a, filesPackage(validEntries()...))
	check := func(raw []byte, policy flatpkg.TrustPolicy, reason string) {
		t.Helper()
		if _, _, err := flatpkg.VerifyFiles(bytes.NewReader(raw), int64(len(raw)), policy, time.Now()); flatpkg.ReasonOf(err) != reason {
			t.Fatalf("verify = %v, want refusal %q", err, reason)
		}
	}
	check(raw, a.Policy("OTHERTEAM1"), flatpkg.ReasonPublisher)
	tampered := bytes.Clone(raw)
	tampered[layout.HeapStart+layout.PayloadOffset] ^= 1
	check(tampered, a.Policy(), flatpkg.ReasonIntegrity)
}
