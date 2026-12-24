package flatpkg_test

import (
	"bytes"
	_ "embed"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// The PackageInfo pkgbuild writes for flatpkgtest.Default(), bzip2-encoded
// as some vendors' archives store it.
//
//go:embed testdata/pkgbuild-packageinfo.bz2
var pkgbuildPackageInfoBzip2 []byte

// The same document as two concatenated bzip2 streams, each half of it: the
// decoder joins them silently, so the verifier must refuse the member.
//
//go:embed testdata/pkgbuild-packageinfo-two-streams.bz2
var pkgbuildPackageInfoTwoStreams []byte

// appleShaped is a product archive as Apple's tools write a notarised vendor
// package (#1606): every name element repeated, pkgbuild's PackageInfo,
// productbuild's Distribution and a stapled ticket after the heap.
func appleShaped() flatpkgtest.Package {
	p := flatpkgtest.Default()
	p.Product, p.RepeatNames, p.PkgbuildLayout, p.GzipPackageInfo = true, true, true, true
	p.Trailing = flatpkgtest.StapledTicket(3 << 10)
	return p
}

// Every real vendor package checked for #1606 (five vendors, all notarised)
// has these shapes; each alone, and all together, must verify with the
// identity read from the signed bytes.
func TestVerifyAcceptsTheArchiveShapesApplesToolsWrite(t *testing.T) {
	a := defaultAuthority(t)
	for _, test := range []struct {
		name   string
		mutate func(*flatpkgtest.Package)
		target flatpkg.Target
		want   string
	}{
		{"repeated name elements", func(p *flatpkgtest.Package) { p.RepeatNames = true; p.Product = true }, shortTarget, "1.2.3"},
		{"pkgbuild PackageInfo", func(p *flatpkgtest.Package) { p.PkgbuildLayout = true }, shortTarget, "1.2.3"},
		{"pkgbuild PackageInfo, bundle version field", func(p *flatpkgtest.Package) { p.PkgbuildLayout = true },
			flatpkg.Target{BundleIdentifier: "com.example.tool", VersionField: flatpkg.BundleVersionField}, "123"},
		{"productbuild Distribution", func(p *flatpkgtest.Package) { p.PkgbuildLayout, p.Product = true, true }, shortTarget, "1.2.3"},
		{"bzip2 PackageInfo", func(p *flatpkgtest.Package) { p.PkgbuildLayout, p.Bzip2PackageInfo = true, pkgbuildPackageInfoBzip2 }, shortTarget, "1.2.3"},
		{"stapled notarisation ticket", func(p *flatpkgtest.Package) { p.Trailing = flatpkgtest.StapledTicket(3 << 10) }, shortTarget, "1.2.3"},
		{"largest stapled ticket", func(p *flatpkgtest.Package) { p.Trailing = flatpkgtest.StapledTicket(64 << 10) }, shortTarget, "1.2.3"},
		{"all together", func(p *flatpkgtest.Package) { *p = appleShaped() }, shortTarget, "1.2.3"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, _, err := a.Build(p)
			if err != nil {
				t.Fatal(err)
			}
			verdict, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), a.Policy(), test.target, time.Now())
			if err != nil {
				t.Fatalf("verify = %v", err)
			}
			if verdict.InstallerIdentifier != "com.example.tool.pkg" || verdict.InstallerVersion != "1.2.3" || verdict.TargetVersion != test.want || verdict.SignerTeamID != flatpkgtest.DefaultTeam {
				t.Fatalf("verdict = %+v", verdict)
			}
		})
	}
}

// Each accepted shape keeps its own limit: differing repeated names, a tail
// that is not a ticket or is too large, an unknown pkg-ref child, a location
// that only a descriptive child carries, and a second definition of the
// target bundle are all refused.
func TestVerifyKeepsTheBoundsOfTheAppleShapes(t *testing.T) {
	a := defaultAuthority(t)
	productbuild := func(p flatpkgtest.Package, replace func(string) string) []byte {
		return []byte(replace(string(flatpkgtest.ProductbuildDistribution(p))))
	}
	for _, test := range []struct {
		name   string
		mutate func(*flatpkgtest.Package)
		reason string
	}{
		{"repeated names that differ", func(p *flatpkgtest.Package) {
			p.RepeatNames, p.MismatchedRepeat = true, "Payload"
		}, ""},
		{"ticket-sized tail without the ticket magic", func(p *flatpkgtest.Package) { p.Trailing = bytes.Repeat([]byte{0x5a}, 3<<10) }, flatpkg.ReasonIntegrity},
		{"arbitrary bytes behind the trailer magic", func(p *flatpkgtest.Package) {
			p.Trailing = append([]byte("t8lr"), bytes.Repeat([]byte{0x5a}, 3<<10-4)...)
		}, flatpkg.ReasonIntegrity},
		{"closing length disagrees with the ticket", func(p *flatpkgtest.Package) {
			p.Trailing = mutatedTicket(3<<10, func(b []byte) { b[len(b)-8]++ })
		}, flatpkg.ReasonIntegrity},
		{"closing trailer of the opening type", func(p *flatpkgtest.Package) {
			p.Trailing = mutatedTicket(3<<10, func(b []byte) { b[len(b)-10] = 1 })
		}, flatpkg.ReasonIntegrity},
		{"opening trailer of another version", func(p *flatpkgtest.Package) { p.Trailing = mutatedTicket(3<<10, func(b []byte) { b[4] = 2 }) }, flatpkg.ReasonIntegrity},
		{"opening trailer with a length", func(p *flatpkgtest.Package) { p.Trailing = mutatedTicket(3<<10, func(b []byte) { b[8] = 1 }) }, flatpkg.ReasonIntegrity},
		{"ticket without its magic", func(p *flatpkgtest.Package) {
			p.Trailing = mutatedTicket(3<<10, func(b []byte) { copy(b[16:], "XXXX") })
		}, flatpkg.ReasonIntegrity},
		{"two framed tickets", func(p *flatpkgtest.Package) {
			p.Trailing = append(flatpkgtest.StapledTicket(2<<10), flatpkgtest.StapledTicket(2<<10)...)
		}, flatpkg.ReasonIntegrity},
		{"bzip2 PackageInfo of two streams", func(p *flatpkgtest.Package) {
			p.PkgbuildLayout, p.Bzip2PackageInfo = true, pkgbuildPackageInfoTwoStreams
		}, flatpkg.ReasonFormat},
		{"location split by a descriptive child", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				return strings.Replace(s, ">#Example.pkg</pkg-ref>", ">#Exa<bundle-version/>mple.pkg</pkg-ref>", 1)
			})
		}, flatpkg.ReasonIdentity},
		{"location in a pkg-ref that has descriptive children", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				return strings.Replace(s, ">#Example.pkg</pkg-ref>", "><bundle-version/>#Example.pkg</pkg-ref>", 1)
			})
		}, flatpkg.ReasonIdentity},
		{"a URL inside bundle-version", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				return strings.Replace(s, "<bundle-version><bundle ", "<bundle-version>https://vendor.example.test/Other.pkg<bundle ", 1)
			})
		}, flatpkg.ReasonIdentity},
		{"text inside must-close", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string { return strings.Replace(s, "<must-close>", "<must-close>note", 1) })
		}, flatpkg.ReasonIdentity},
		{"namespaced must-close", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				s = strings.Replace(s, "<must-close>", `<x:must-close xmlns:x="urn:example">`, 1)
				return strings.Replace(s, "</must-close>", "</x:must-close>", 1)
			})
		}, flatpkg.ReasonIdentity},
		{"ticket larger than the bound", func(p *flatpkgtest.Package) { p.Trailing = flatpkgtest.StapledTicket(64<<10 + 1) }, flatpkg.ReasonIntegrity},
		{"ticket smaller than any real one", func(p *flatpkgtest.Package) { p.Trailing = flatpkgtest.StapledTicket(1<<10 - 1) }, flatpkg.ReasonIntegrity},
		{"unknown element inside a pkg-ref", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string { return strings.Replace(s, "<must-close>", "<script>", 1) })
			p.Distribution = []byte(strings.Replace(string(p.Distribution), "</must-close>", "</script>", 1))
		}, flatpkg.ReasonIdentity},
		{"location only inside a descriptive child", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				s = strings.Replace(s, ">#Example.pkg</pkg-ref>", "/>", 1)
				return strings.Replace(s, "<must-close><app id=\"com.example.tool\"/></must-close>", "<must-close>#Example.pkg</must-close>", 1)
			})
		}, flatpkg.ReasonIdentity},
		{"descriptive children nested too deep", func(p *flatpkgtest.Package) {
			p.Product, p.PkgbuildLayout = true, true
			p.Distribution = productbuild(*p, func(s string) string {
				return strings.Replace(s, "<app id=\"com.example.tool\"/>", "<app><bundle><bundle-version/></bundle></app>", 1)
			})
		}, flatpkg.ReasonIdentity},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, _, err := a.Build(p)
			if err != nil {
				t.Fatal(err)
			}
			_, err = flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), a.Policy(), shortTarget, time.Now())
			want := test.reason
			if want == "" {
				want = flatpkg.ReasonFormat
			}
			if reason := flatpkg.ReasonOf(err); reason != want {
				t.Fatalf("verify = %v (reason %q), want %q", err, reason, want)
			}
		})
	}
}

// A ticket-sized tail that is not a framed ticket is refused after reading
// only its framing: the two 16-byte trailers and the ticket's four-byte magic,
// never a member or the signature.
func TestVerifyReadsOnlyTheTicketFramingOfAnUnreferencedTail(t *testing.T) {
	a := defaultAuthority(t)
	for name, tail := range map[string][]byte{
		"filler":                bytes.Repeat([]byte{0x5a}, 3<<10),
		"framed without magic":  mutatedTicket(3<<10, func(b []byte) { copy(b[16:], "XXXX") }),
		"framed, wrong closing": mutatedTicket(3<<10, func(b []byte) { b[len(b)-8]++ }),
	} {
		t.Run(name, func(t *testing.T) {
			p := flatpkgtest.Default()
			p.Trailing = tail
			raw, layout, err := a.Build(p)
			if err != nil {
				t.Fatal(err)
			}
			spy := &readSpy{inner: bytes.NewReader(raw)}
			if _, err := flatpkg.Verify(spy, int64(len(raw)), a.Policy(), shortTarget, time.Now()); flatpkg.ReasonOf(err) != flatpkg.ReasonIntegrity {
				t.Fatalf("verify = %v, want an integrity refusal", err)
			}
			contentStart := int64(layout.HeapStart + 20)
			start, end := int64(len(raw)-len(tail)), int64(len(raw))
			allowed := map[[2]int64]bool{{start, 16}: true, {start + 16, 4}: true, {end - 16, 16}: true}
			for _, r := range spy.reads {
				if r[0]+r[1] > contentStart && !allowed[r] {
					t.Errorf("read of %d bytes at %d: past %d only the ticket framing may be read", r[1], r[0], contentStart)
				}
			}
		})
	}
}

// mutatedTicket is a framed ticket of size bytes with one change applied.
func mutatedTicket(size int, change func([]byte)) []byte {
	out := flatpkgtest.StapledTicket(size)
	change(out)
	return out
}
