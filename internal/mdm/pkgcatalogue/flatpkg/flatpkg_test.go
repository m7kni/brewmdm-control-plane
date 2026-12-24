package flatpkg_test

import (
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

var (
	authorityOnce sync.Once
	authority     *flatpkgtest.Authority
	authorityErr  error
)

func defaultAuthority(t *testing.T) *flatpkgtest.Authority {
	t.Helper()
	authorityOnce.Do(func() { authority, authorityErr = flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{}) })
	if authorityErr != nil {
		t.Fatal(authorityErr)
	}
	return authority
}

var shortTarget = flatpkg.Target{BundleIdentifier: "com.example.tool", VersionField: flatpkg.ShortVersionField}

func build(t *testing.T, a *flatpkgtest.Authority, p flatpkgtest.Package) ([]byte, flatpkgtest.Layout) {
	t.Helper()
	raw, layout, err := a.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw, layout
}

func verify(raw []byte, policy flatpkg.TrustPolicy, target flatpkg.Target) (flatpkg.Verdict, error) {
	return flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), policy, target, time.Now())
}

func TestVerifyAdmitsSignedComponentAndProductArchives(t *testing.T) {
	a := defaultAuthority(t)
	for _, test := range []struct {
		name    string
		mutate  func(*flatpkgtest.Package)
		target  flatpkg.Target
		version string
	}{
		{"component sha1", func(*flatpkgtest.Package) {}, shortTarget, "1.2.3"},
		{"component sha256", func(p *flatpkgtest.Package) { p.Checksum = "sha256" }, shortTarget, "1.2.3"},
		{"product archive", func(p *flatpkgtest.Package) { p.Product = true }, shortTarget, "1.2.3"},
		{"zlib PackageInfo", func(p *flatpkgtest.Package) { p.GzipPackageInfo = true }, shortTarget, "1.2.3"},
		{"bundle version field", func(*flatpkgtest.Package) {}, flatpkg.Target{BundleIdentifier: "com.example.tool", VersionField: flatpkg.BundleVersionField}, "123"},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, _ := build(t, a, p)
			verdict, err := verify(raw, a.Policy(), test.target)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if verdict.InstallerIdentifier != "com.example.tool.pkg" || verdict.InstallerVersion != "1.2.3" || verdict.TargetBundleIdentifier != "com.example.tool" || verdict.TargetVersion != test.version {
				t.Fatalf("identity = %+v", verdict)
			}
			if verdict.SignerTeamID != flatpkgtest.DefaultTeam || verdict.SignerLeafSHA256 == ([32]byte{}) || verdict.VerifierVersion != flatpkg.VerifierVersion || verdict.PolicyVersion != "synthetic-test-policy.v1" {
				t.Fatalf("provenance = %+v", verdict)
			}
			if verdict.Revocation != "not-checked" || verdict.SigningTime != "not-asserted" {
				t.Fatalf("limits not recorded: %+v", verdict)
			}
		})
	}
}

// A tampered archive is refused even though its own upload hash is, by
// construction, correct for the tampered bytes: the server never trusts a
// submitted digest as a signature verdict.
func TestVerifyRefusesTamperedArchives(t *testing.T) {
	a := defaultAuthority(t)
	raw, layout := build(t, a, flatpkgtest.Default())
	flip := func(at int) []byte {
		out := bytes.Clone(raw)
		out[at] ^= 0x01
		return out
	}
	for _, test := range []struct {
		name   string
		raw    []byte
		reason string
	}{
		{"payload byte", flip(layout.HeapStart + layout.PayloadOffset + 3), flatpkg.ReasonIntegrity},
		{"table of contents byte", flip(layout.TOCStart + layout.TOCLength - 2), ""},
		{"recorded digest", flip(layout.HeapStart + 1), flatpkg.ReasonIntegrity},
		{"signature byte", flip(layout.HeapStart + layout.SignatureOffset + 10), flatpkg.ReasonSignature},
		{"trailing bytes", append(bytes.Clone(raw), []byte("unreferenced")...), flatpkg.ReasonIntegrity},
		{"truncated", raw[:len(raw)-1], ""},
		{"not xar", append([]byte("zar!"), raw[4:]...), flatpkg.ReasonFormat},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := verify(test.raw, a.Policy(), shortTarget)
			reason := flatpkg.ReasonOf(err)
			if reason == "" {
				t.Fatalf("verify = %v, want a refusal", err)
			}
			if test.reason != "" && reason != test.reason {
				t.Fatalf("reason = %q, want %q", reason, test.reason)
			}
		})
	}
}

func TestVerifyRefusesUntrustedOrWrongPurposeSigners(t *testing.T) {
	a := defaultAuthority(t)
	raw, _ := build(t, a, flatpkgtest.Default())
	other, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify(raw, other.Policy(flatpkgtest.DefaultTeam), shortTarget); flatpkg.ReasonOf(err) != flatpkg.ReasonTrust {
		t.Fatalf("unknown root = %v, want trust refusal", err)
	}
	if _, err := verify(raw, a.Policy("OTHERTEAM1"), shortTarget); flatpkg.ReasonOf(err) != flatpkg.ReasonPublisher {
		t.Fatalf("unapproved team = %v, want publisher refusal", err)
	}
	if _, err := verify(raw, flatpkg.TrustPolicy{}, shortTarget); flatpkg.ReasonOf(err) != flatpkg.ReasonTrust {
		t.Fatalf("empty policy = %v, want trust refusal", err)
	}
	for _, test := range []struct {
		name    string
		options flatpkgtest.AuthorityOptions
		reason  string
	}{
		{"no installer marker", flatpkgtest.AuthorityOptions{OmitInstallerMarker: true}, flatpkg.ReasonTrust},
		{"no Developer ID intermediate marker", flatpkgtest.AuthorityOptions{OmitIntermediateMarker: true}, flatpkg.ReasonTrust},
		{"expired leaf", flatpkgtest.AuthorityOptions{LeafNotBefore: time.Now().Add(-48 * time.Hour), LeafNotAfter: time.Now().Add(-time.Hour)}, flatpkg.ReasonTrust},
	} {
		t.Run(test.name, func(t *testing.T) {
			signer, err := flatpkgtest.NewAuthority(test.options)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := build(t, signer, flatpkgtest.Default())
			if _, err := verify(raw, signer.Policy(), shortTarget); flatpkg.ReasonOf(err) != test.reason {
				t.Fatalf("verify = %v, want %q", err, test.reason)
			}
		})
	}
	// Apple marks the installer extension critical on some certificates. The
	// verifier handles both markers itself, so that alone is not a refusal.
	critical, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{CriticalMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	criticalRaw, _ := build(t, critical, flatpkgtest.Default())
	if _, err := verify(criticalRaw, critical.Policy(), shortTarget); err != nil {
		t.Fatalf("critical Developer ID markers refused: %v", err)
	}
}

func TestVerifyRefusesAmbiguousOrMissingTargets(t *testing.T) {
	a := defaultAuthority(t)
	for _, test := range []struct {
		name   string
		mutate func(*flatpkgtest.Package)
		target flatpkg.Target
		reason string
	}{
		{"two components", func(p *flatpkgtest.Package) { p.ExtraPackageInfo = true }, shortTarget, flatpkg.ReasonIdentity},
		{"no app bundle", func(p *flatpkgtest.Package) { p.OmitBundle = true }, shortTarget, flatpkg.ReasonTarget},
		{"other bundle selected", func(*flatpkgtest.Package) {}, flatpkg.Target{BundleIdentifier: "com.example.other", VersionField: flatpkg.ShortVersionField}, flatpkg.ReasonTarget},
		{"empty selected version", func(p *flatpkgtest.Package) { p.ShortVersion = "" }, shortTarget, flatpkg.ReasonTarget},
		{"unknown version field", func(*flatpkgtest.Package) {}, flatpkg.Target{BundleIdentifier: "com.example.tool", VersionField: "Version"}, flatpkg.ReasonTarget},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, _ := build(t, a, p)
			if _, err := verify(raw, a.Policy(), test.target); flatpkg.ReasonOf(err) != test.reason {
				t.Fatalf("verify = %v, want %q", err, test.reason)
			}
		})
	}
}

// allocated reports the bytes allocated while run executes.
func allocated(run func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func fileBomb(size int) []byte {
	const head = `<?xml version="1.0" encoding="UTF-8"?><xar><toc>`
	const tail = `</toc></xar>`
	entry := `<file><name>a</name></file>`
	return []byte(head + strings.Repeat(entry, (size-len(head)-len(tail))/len(entry)) + tail)
}

// A small upload whose table of contents inflates to a huge, valid-looking
// file list is refused without inflating or decoding it all. The checksum
// at heap offset 0 is correct, so only the parse bounds stand in the way.
func TestVerifyBoundsTableOfContentsWork(t *testing.T) {
	a := defaultAuthority(t)
	for _, test := range []struct {
		name    string
		toc     []byte
		level   int
		ceiling uint64
	}{
		// 40 KB on the wire, 16 MiB inflated: refused by the inflate ratio.
		{"highly compressed file list", fileBomb(16_776_148), zlib.BestCompression, 4 << 20},
		// Stored, so the ratio passes: refused by the element bounds while parsing.
		{"stored file list", fileBomb(3 << 20), zlib.NoCompression, 24 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := flatpkgtest.RawArchive(test.toc, test.level)
			if err != nil {
				t.Fatal(err)
			}
			var verr error
			used := allocated(func() { _, verr = verify(raw, a.Policy(), shortTarget) })
			if flatpkg.ReasonOf(verr) != flatpkg.ReasonFormat {
				t.Fatalf("verify = %v, want a format refusal", verr)
			}
			if used > test.ceiling {
				t.Fatalf("a %d-byte upload allocated %d bytes, ceiling %d", len(raw), used, test.ceiling)
			}
		})
	}
	// A table of contents whose recorded checksum is wrong is refused before
	// it is inflated at all.
	raw, err := flatpkgtest.RawArchive(fileBomb(256<<10), zlib.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	var verr error
	if used := allocated(func() { _, verr = verify(raw, a.Policy(), shortTarget) }); flatpkg.ReasonOf(verr) != flatpkg.ReasonIntegrity || used > 1<<20 {
		t.Fatalf("bad checksum = %v after %d bytes, want an integrity refusal before inflating", verr, used)
	}
}

// Attributes, single tokens and bytes after the zlib stream are bounded too,
// and refused while the table of contents streams out of zlib, before it is
// held in memory or tokenised.
func TestVerifyBoundsAttributesTokensAndStreamEnd(t *testing.T) {
	a := defaultAuthority(t)
	attributes := func(count int) []byte {
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><xar><toc><file`)
		name := make([]byte, 4)
		for range count {
			_, _ = rand.Read(name)
			b.WriteString(" a" + hex.EncodeToString(name) + `=""`)
		}
		b.WriteString(`/></toc></xar>`)
		return []byte(b.String())
	}
	random := make([]byte, 600<<10)
	_, _ = rand.Read(random)
	longText := []byte(`<?xml version="1.0" encoding="UTF-8"?><xar><toc><creation-time>` + hex.EncodeToString(random) + `</creation-time></toc></xar>`)
	for _, test := range []struct {
		name    string
		toc     []byte
		level   int
		padding int
		ceiling uint64
	}{
		{"one element with half a million attributes", attributes(500_000), zlib.BestCompression, 0, 8 << 20},
		{"one oversized text token", longText, zlib.BestCompression, 0, 4 << 20},
		// Padding after the stream used to satisfy the inflate ratio.
		{"zlib stream padded to pass the ratio", fileBomb(16_776_148), zlib.BestCompression, 240 << 10, 4 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := flatpkgtest.PaddedRawArchive(test.toc, test.level, test.padding)
			if err != nil {
				t.Fatal(err)
			}
			var verr error
			used := allocated(func() { _, verr = verify(raw, a.Policy(), shortTarget) })
			if flatpkg.ReasonOf(verr) != flatpkg.ReasonFormat {
				t.Fatalf("verify = %v, want a format refusal", verr)
			}
			if used > test.ceiling {
				t.Fatalf("a %d-byte upload allocated %d bytes, ceiling %d", len(raw), used, test.ceiling)
			}
		})
	}
}

// Exactly one PackageInfo is accepted, in exactly one place: at the root of a
// component package, or in the one component a product archive's
// Distribution references in-archive. Any other PackageInfo, at any depth, or
// any remote or extra component reference, is refused.
func TestVerifyRefusesPackageInfoOutsideTheOneComponent(t *testing.T) {
	a := defaultAuthority(t)
	other := []byte(`<pkg-info format-version="2" identifier="com.example.helper.pkg" version="1.0"></pkg-info>`)
	distribution := func(refs string) []byte {
		return []byte(`<?xml version="1.0" encoding="utf-8"?><installer-gui-script minSpecVersion="2">` + refs + `</installer-gui-script>`)
	}
	for _, test := range []struct {
		name   string
		mutate func(*flatpkgtest.Package)
	}{
		{"second PackageInfo in a non-component folder", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Files = []flatpkgtest.File{{Path: []string{"Helper", "PackageInfo"}, Data: other}}
		}},
		{"nested PackageInfo beside a component package", func(p *flatpkgtest.Package) {
			p.Files = []flatpkgtest.File{{Path: []string{"Resources", "Deep", "PackageInfo"}, Data: other}}
		}},
		{"component package with a Distribution", func(p *flatpkgtest.Package) {
			p.Files = []flatpkgtest.File{{Path: []string{"Distribution"}, Data: flatpkgtest.DefaultDistribution(p.Identifier, p.Version)}}
		}},
		{"remote component reference", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<pkg-ref id="com.example.tool.pkg">#Example.pkg</pkg-ref><pkg-ref id="com.example.tool.pkg">https://downloads.example.test/extra.pkg</pkg-ref>`)
		}},
		{"two in-archive references", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<pkg-ref id="com.example.tool.pkg">#Example.pkg</pkg-ref><pkg-ref id="com.example.other.pkg">#Other.pkg</pkg-ref>`)
		}},
		{"reference to a missing component", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<pkg-ref id="com.example.tool.pkg">#Missing.pkg</pkg-ref>`)
		}},
		{"no in-archive reference", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<pkg-ref id="com.example.tool.pkg"/>`)
		}},
		{"located reference inside a choice", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<choice id="default"><pkg-ref id="com.example.tool.pkg">#Example.pkg</pkg-ref></choice><pkg-ref id="com.example.tool.pkg">#Example.pkg</pkg-ref>`)
		}},
		{"reference nested outside root and choice", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<options><pkg-ref id="com.example.tool.pkg">https://downloads.example.test/extra.pkg</pkg-ref></options><pkg-ref id="com.example.tool.pkg">#Example.pkg</pkg-ref>`)
		}},
		{"component folder with a payload and no PackageInfo", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Files = []flatpkgtest.File{{Path: []string{"Helper.pkg", "Payload"}, Data: []byte("inert second payload")}}
		}},
		{"reference identifier is not the component's", func(p *flatpkgtest.Package) {
			p.Product = true
			p.Distribution = distribution(`<pkg-ref id="com.example.other.pkg">#Example.pkg</pkg-ref>`)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := flatpkgtest.Default()
			test.mutate(&p)
			raw, _ := build(t, a, p)
			if _, err := verify(raw, a.Policy(), shortTarget); flatpkg.ReasonOf(err) != flatpkg.ReasonIdentity {
				t.Fatalf("verify = %v, want an identity refusal", err)
			}
		})
	}
}

// When the leaf lists extended key usages, one must be Apple's Developer ID
// Installer usage; a leaf that lists none keeps the marker-only check.
func TestVerifyRequiresTheInstallerUsageWhenTheLeafListsUsages(t *testing.T) {
	for _, test := range []struct {
		name    string
		options flatpkgtest.AuthorityOptions
		refused bool
	}{
		{"code signing only", flatpkgtest.AuthorityOptions{LeafEKUs: []asn1.ObjectIdentifier{}, LeafExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, true},
		{"another Apple usage", flatpkgtest.AuthorityOptions{LeafEKUs: []asn1.ObjectIdentifier{{1, 2, 840, 113635, 100, 4, 9}}}, true},
		{"no usages listed", flatpkgtest.AuthorityOptions{LeafEKUs: []asn1.ObjectIdentifier{}}, false},
		{"installer usage beside code signing", flatpkgtest.AuthorityOptions{LeafExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			signer, err := flatpkgtest.NewAuthority(test.options)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := build(t, signer, flatpkgtest.Default())
			_, err = verify(raw, signer.Policy(), shortTarget)
			if test.refused && flatpkg.ReasonOf(err) != flatpkg.ReasonTrust {
				t.Fatalf("verify = %v, want a trust refusal", err)
			}
			if !test.refused && err != nil {
				t.Fatalf("verify = %v, want a verdict", err)
			}
		})
	}
}

// The byte-level bounds still admit ordinary markup: comments, CDATA scripts
// and single-quoted attributes. A DTD is refused.
func TestVerifyLexicalBoundsAdmitOrdinaryDistributions(t *testing.T) {
	a := defaultAuthority(t)
	ordinary := `<?xml version="1.0" encoding="utf-8"?><installer-gui-script minSpecVersion='2'><!-- built by a test --><script><![CDATA[function check() { return 1 < 2 && "a" != 'b'; }]]></script><choice id="default"><pkg-ref id="com.example.tool.pkg"/></choice><pkg-ref id="com.example.tool.pkg" version="1.2.3">#Example.pkg</pkg-ref></installer-gui-script>`
	p := flatpkgtest.Default()
	p.Product, p.Distribution = true, []byte(ordinary)
	raw, _ := build(t, a, p)
	if _, err := verify(raw, a.Policy(), shortTarget); err != nil {
		t.Fatalf("ordinary Distribution refused: %v", err)
	}
	p.Distribution = []byte(strings.Replace(ordinary, "<installer-gui-script", `<!DOCTYPE x [<!ENTITY e "e">]><installer-gui-script`, 1))
	raw, _ = build(t, a, p)
	if _, err := verify(raw, a.Policy(), shortTarget); flatpkg.ReasonOf(err) != flatpkg.ReasonIdentity {
		t.Fatalf("Distribution with a DTD = %v, want an identity refusal", err)
	}
}
