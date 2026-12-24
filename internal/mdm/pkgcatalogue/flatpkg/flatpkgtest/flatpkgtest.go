// Package flatpkgtest builds inert, synthetic signed flat packages for tests.
// Its certificate authority is generated in process and is never a real
// Apple or Developer ID identity; payloads are fixed text, never executables.
package flatpkgtest

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- fixtures reproduce the xar SHA-1 table of contents form.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"hash"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
)

// OIDInstallerEKU is Apple's Developer ID Installer extended key usage.
var OIDInstallerEKU = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 4, 13}

var (
	oidInstaller    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 1, 14}
	oidIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 6}
)

// DefaultTeam is the synthetic team identifier of the default authority.
const DefaultTeam = "EXAMPLE001"

// AuthorityOptions shape the synthetic chain for negative cases.
type AuthorityOptions struct {
	Team                   string
	CriticalMarkers        bool
	OmitInstallerMarker    bool
	OmitIntermediateMarker bool
	LeafNotBefore          time.Time
	LeafNotAfter           time.Time
	// LeafEKUs replaces the leaf's extended key usages. Nil gives Apple's
	// Developer ID Installer usage; an empty slice gives no extension.
	LeafEKUs []asn1.ObjectIdentifier
	// LeafExtKeyUsage adds standard extended key usages to the leaf.
	LeafExtKeyUsage []x509.ExtKeyUsage
}

// Authority is a synthetic root, Developer ID shaped intermediate and
// installer leaf.
type Authority struct {
	Root         *x509.Certificate
	Intermediate *x509.Certificate
	Leaf         *x509.Certificate
	leafKey      *rsa.PrivateKey
	Team         string
}

// NewAuthority generates a fresh chain.
func NewAuthority(options AuthorityOptions) (*Authority, error) {
	if options.Team == "" {
		options.Team = DefaultTeam
	}
	now := time.Now()
	if options.LeafNotBefore.IsZero() {
		options.LeafNotBefore = now.Add(-time.Hour)
	}
	if options.LeafNotAfter.IsZero() {
		options.LeafNotAfter = now.Add(365 * 24 * time.Hour)
	}
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	intermediateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic Test Root", Organization: []string{"Example Test Authority"}},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	intermediate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Synthetic Developer ID Test CA", Organization: []string{"Example Test Authority"}},
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if !options.OmitIntermediateMarker {
		intermediate.ExtraExtensions = []pkix.Extension{{Id: oidIntermediate, Critical: options.CriticalMarkers, Value: []byte{0x05, 0x00}}}
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediate, rootCert, &intermediateKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	intermediateCert, _ := x509.ParseCertificate(intermediateDER)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			CommonName:         "Developer ID Installer: Example Test Publisher (" + options.Team + ")",
			OrganizationalUnit: []string{options.Team}, Organization: []string{"Example Test Publisher"},
		},
		NotBefore: options.LeafNotBefore, NotAfter: options.LeafNotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		UnknownExtKeyUsage: options.LeafEKUs, ExtKeyUsage: options.LeafExtKeyUsage,
	}
	if options.LeafEKUs == nil {
		leaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{OIDInstallerEKU}
	}
	if !options.OmitInstallerMarker {
		leaf.ExtraExtensions = []pkix.Extension{{Id: oidInstaller, Critical: options.CriticalMarkers, Value: []byte{0x05, 0x00}}}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, intermediateCert, &leafKey.PublicKey, intermediateKey)
	if err != nil {
		return nil, err
	}
	leafCert, _ := x509.ParseCertificate(leafDER)
	return &Authority{Root: rootCert, Intermediate: intermediateCert, Leaf: leafCert, leafKey: leafKey, Team: options.Team}, nil
}

// Policy trusts this authority's root for the given teams (its own team when
// none are named).
func (a *Authority) Policy(teams ...string) flatpkg.TrustPolicy {
	if len(teams) == 0 {
		teams = []string{a.Team}
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.Root)
	approved := map[string]bool{}
	for _, team := range teams {
		approved[team] = true
	}
	return flatpkg.TrustPolicy{Version: "synthetic-test-policy.v1", Roots: roots, Teams: approved}
}

// SignSourceFixture signs an inert source fixture with the synthetic leaf.
// Its signature is distinct from a xar signature and valid only for fixtures.
func (a *Authority) SignSourceFixture(body string) ([]byte, error) {
	digest := sha256.Sum256(sourceFixtureMessage(body))
	return rsa.SignPKCS1v15(rand.Reader, a.leafKey, crypto.SHA256, digest[:])
}

// VerifySourceFixture checks the detached signature against this synthetic leaf,
// not against a signer or trust root supplied with the fixture.
func (a *Authority) VerifySourceFixture(body string, signature []byte) error {
	return a.Leaf.CheckSignature(x509.SHA256WithRSA, sourceFixtureMessage(body), signature)
}

func sourceFixtureMessage(body string) []byte {
	return []byte("brewmdm inert source fixture v1\x00" + body)
}

// Package describes one fixture archive.
type Package struct {
	Identifier    string
	Version       string
	BundleID      string
	ShortVersion  string
	BundleVersion string
	// Payload is the inert stand-in for the package payload.
	Payload []byte
	// Checksum is "sha1" (the default) or "sha256".
	Checksum string
	// Product wraps the component in a product archive with a Distribution.
	Product bool
	// GzipPackageInfo stores PackageInfo zlib-encoded, as xar's x-gzip.
	GzipPackageInfo bool
	// ExtraPackageInfo adds a second component, making the identity ambiguous.
	ExtraPackageInfo bool
	// OmitBundle leaves the app bundle out of PackageInfo.
	OmitBundle bool
	// Trailing appends unreferenced bytes after the heap.
	Trailing []byte
	// Distribution replaces the product archive's Distribution document.
	Distribution []byte
	// Files adds archive members at any path, stored as is.
	Files []File
	// ExtendedAttributes adds one stored XAR ea before each named member's
	// data. Keys are archive paths separated by slashes.
	ExtendedAttributes map[string]ExtendedAttribute
	// MisdeclaredAttributes stores a named member's attributes straight after
	// its data and declares each one at the start of Payload instead, as
	// Apple's tools can.
	MisdeclaredAttributes map[string][]ExtendedAttribute
	// Unlisted stores bytes straight before the named member's data without
	// declaring them, as productbuild leaves an extra copy of a resource.
	Unlisted map[string][]byte
	// OmitChainIntermediate leaves the issuing intermediate out of the
	// signature's certificates, as a package relying on the verifier's own
	// intermediates would.
	OmitChainIntermediate bool
	// RepeatNames writes every member's name element twice, as Apple's xar
	// does. MismatchedRepeat names one member whose second name element then
	// differs from its first.
	RepeatNames      bool
	MismatchedRepeat string
	// PkgbuildLayout writes PackageInfo as pkgbuild does (top-level bundle
	// definitions, bundle-version naming them by id) and, for a product
	// archive, the Distribution as productbuild does (descriptive children
	// inside its pkg-refs).
	PkgbuildLayout bool
	// Bzip2PackageInfo stores PackageInfo as this bzip2 stream (xar's
	// x-bzip2), which must decode to the document the other fields describe.
	Bzip2PackageInfo []byte
	// PayloadOffsetShift and PayloadLengthShift change the heap region the
	// table of contents declares for Payload, and SignatureOffsetShift the
	// one it declares for the signature, without moving any bytes. They build
	// archives whose layout lies.
	PayloadOffsetShift, PayloadLengthShift, SignatureOffsetShift int
}

// File is one extra archive member.
type File struct {
	Path []string
	Data []byte
}

// ExtendedAttribute is inert metadata declared under a file in the XAR TOC.
type ExtendedAttribute struct {
	Name string
	Data []byte
}

// DefaultDistribution names the one component by an in-archive reference,
// as productbuild writes it.
func DefaultDistribution(identifier, version string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?><installer-gui-script minSpecVersion="2"><choices-outline><line choice="default"/></choices-outline><choice id="default"><pkg-ref id="` + xmlEscape(identifier) + `"/></choice><pkg-ref id="` + xmlEscape(identifier) + `" version="` + xmlEscape(version) + `" onConclusion="none">#Example.pkg</pkg-ref></installer-gui-script>`)
}

// Layout locates pieces of a built archive so tests can tamper with them.
type Layout struct {
	TOCStart, TOCLength              int
	HeapStart                        int
	SignatureOffset, SignatureLength int
	PayloadOffset, PayloadLength     int
}

// Default returns a valid component package description.
func Default() Package {
	return Package{
		Identifier: "com.example.tool.pkg", Version: "1.2.3",
		BundleID: "com.example.tool", ShortVersion: "1.2.3", BundleVersion: "123",
		Payload: []byte("inert fixture payload: not an installer, not executable\n"),
	}
}

// Build signs p with the authority's leaf.
func (a *Authority) Build(p Package) ([]byte, Layout, error) {
	if p.Checksum == "" {
		p.Checksum = "sha1"
	}
	var newHash func() hash.Hash
	var hashID crypto.Hash
	var algorithmID uint32
	switch p.Checksum {
	case "sha1":
		newHash, hashID, algorithmID = sha1.New, crypto.SHA1, 1
	case "sha256":
		newHash, hashID, algorithmID = sha256.New, crypto.SHA256, 3
	default:
		return nil, Layout{}, fmt.Errorf("unsupported checksum %q", p.Checksum)
	}
	info := packageInfo(p)
	storedInfo := info
	encoding := "application/octet-stream"
	if p.Bzip2PackageInfo != nil {
		decoded, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(p.Bzip2PackageInfo)))
		if err != nil || !bytes.Equal(decoded, info) {
			return nil, Layout{}, fmt.Errorf("bzip2 PackageInfo does not decode to the described document")
		}
		storedInfo, encoding = p.Bzip2PackageInfo, "application/x-bzip2"
	}
	if p.GzipPackageInfo {
		var buffer bytes.Buffer
		writer := zlib.NewWriter(&buffer)
		_, _ = writer.Write(info)
		_ = writer.Close()
		storedInfo, encoding = buffer.Bytes(), "application/x-gzip"
	}
	digestSize := newHash().Size()
	signatureSize := a.leafKey.Size()
	type entry struct {
		path    []string
		stored  []byte
		decoded []byte
		enc     string
	}
	componentDir := []string{}
	if p.Product {
		componentDir = []string{"Example.pkg"}
	}
	entries := []entry{
		{path: append(append([]string{}, componentDir...), "PackageInfo"), stored: storedInfo, decoded: info, enc: encoding},
		{path: append(append([]string{}, componentDir...), "Payload"), stored: p.Payload, decoded: p.Payload, enc: "application/octet-stream"},
	}
	if p.Product {
		distribution := p.Distribution
		if distribution == nil && p.PkgbuildLayout {
			distribution = ProductbuildDistribution(p)
		}
		if distribution == nil {
			distribution = DefaultDistribution(p.Identifier, p.Version)
		}
		entries = append([]entry{{path: []string{"Distribution"}, stored: distribution, decoded: distribution, enc: "application/octet-stream"}}, entries...)
	}
	for _, extra := range p.Files {
		entries = append(entries, entry{path: extra.Path, stored: extra.Data, decoded: extra.Data, enc: "application/octet-stream"})
	}
	if p.ExtraPackageInfo {
		second := []byte(`<pkg-info format-version="2" identifier="com.example.other.pkg" version="9.9"></pkg-info>`)
		entries = append(entries, entry{path: []string{"Other.pkg", "PackageInfo"}, stored: second, decoded: second, enc: "application/octet-stream"})
	}
	offset := digestSize + signatureSize
	nameXML := func(name string) string {
		element := "<name>" + xmlEscape(name) + "</name>"
		if p.RepeatNames && name == p.MismatchedRepeat {
			return element + "<name>" + xmlEscape(name+"-other") + "</name>"
		}
		if p.RepeatNames {
			return element + element
		}
		return element
	}
	var heap bytes.Buffer
	type node struct {
		name     string
		xml      string
		children []*node
	}
	root := &node{}
	var layout Layout
	nextID := 1
	extentXML := func(at, length int, stored, decoded []byte, encoding string) string {
		archived := newHash()
		archived.Write(stored)
		extracted := newHash()
		extracted.Write(decoded)
		return fmt.Sprintf(`<length>%d</length><offset>%d</offset><size>%d</size><encoding style="%s"/><archived-checksum style="%s">%s</archived-checksum><extracted-checksum style="%s">%s</extracted-checksum>`,
			length, at, len(decoded), encoding, p.Checksum, hex.EncodeToString(archived.Sum(nil)), p.Checksum, hex.EncodeToString(extracted.Sum(nil)))
	}
	fileXML := func(e entry, at int, ea string) string {
		length := len(e.stored)
		if e.path[len(e.path)-1] == "Payload" {
			at += p.PayloadOffsetShift
			length += p.PayloadLengthShift
		}
		return fmt.Sprintf(`<file id="%d">%s<type>file</type>%s<data>%s</data></file>`,
			nextID, nameXML(e.path[len(e.path)-1]), ea, extentXML(at, length, e.stored, e.decoded, e.enc))
	}
	for _, e := range entries {
		parent := root
		for _, dir := range e.path[:len(e.path)-1] {
			var found *node
			for _, child := range parent.children {
				if child.xml == "" && child.name == dir {
					found = child
				}
			}
			if found == nil {
				found = &node{name: dir}
				parent.children = append(parent.children, found)
			}
			parent = found
		}
		unlisted := p.Unlisted[strings.Join(e.path, "/")]
		heap.Write(unlisted)
		offset += len(unlisted)
		var ea string
		if attribute, ok := p.ExtendedAttributes[strings.Join(e.path, "/")]; ok {
			data := attribute.Data
			ea = `<ea id="0"><name>` + xmlEscape(attribute.Name) + `</name>` +
				extentXML(offset, len(data), data, data, "application/octet-stream") + `</ea>`
			heap.Write(data)
			offset += len(data)
		}
		var trailing []byte
		for i, attribute := range p.MisdeclaredAttributes[strings.Join(e.path, "/")] {
			ea += fmt.Sprintf(`<ea id="%d"><name>%s</name>%s</ea>`, i, xmlEscape(attribute.Name),
				extentXML(layout.PayloadOffset, len(attribute.Data), attribute.Data, attribute.Data, "application/octet-stream"))
			trailing = append(trailing, attribute.Data...)
		}
		parent.children = append(parent.children, &node{name: e.path[len(e.path)-1], xml: fileXML(e, offset, ea)})
		nextID++
		if e.path[len(e.path)-1] == "Payload" {
			layout.PayloadOffset, layout.PayloadLength = offset, len(e.stored)
		}
		heap.Write(e.stored)
		heap.Write(trailing)
		offset += len(e.stored) + len(trailing)
	}
	var render func(*node) string
	render = func(n *node) string {
		if n.xml != "" {
			return n.xml
		}
		var inner strings.Builder
		for _, child := range n.children {
			inner.WriteString(render(child))
		}
		if n == root {
			return inner.String()
		}
		nextID++
		return fmt.Sprintf(`<file id="%d">%s<type>directory</type>%s</file>`, nextID, nameXML(n.name), inner.String())
	}
	var tree strings.Builder
	tree.WriteString(render(root))
	certificates := ""
	chain := []*x509.Certificate{a.Leaf, a.Intermediate, a.Root}
	if p.OmitChainIntermediate {
		chain = []*x509.Certificate{a.Leaf, a.Root}
	}
	for _, certificate := range chain {
		certificates += "<X509Certificate>" + base64.StdEncoding.EncodeToString(certificate.Raw) + "</X509Certificate>"
	}
	toc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><xar><toc><creation-time>2026-11-27T00:00:00</creation-time><checksum style="%s"><offset>0</offset><size>%d</size></checksum><signature style="RSA"><offset>%d</offset><size>%d</size><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data>%s</X509Data></KeyInfo></signature>%s</toc></xar>`,
		p.Checksum, digestSize, digestSize+p.SignatureOffsetShift, signatureSize, certificates, tree.String())
	var compressed bytes.Buffer
	writer := zlib.NewWriter(&compressed)
	_, _ = writer.Write([]byte(toc))
	_ = writer.Close()
	tocDigest := newHash()
	tocDigest.Write(compressed.Bytes())
	sum := tocDigest.Sum(nil)
	signature, err := rsa.SignPKCS1v15(rand.Reader, a.leafKey, hashID, sum)
	if err != nil {
		return nil, Layout{}, err
	}
	var out bytes.Buffer
	var head [28]byte
	copy(head[:4], "xar!")
	binary.BigEndian.PutUint16(head[4:6], 28)
	binary.BigEndian.PutUint16(head[6:8], 1)
	binary.BigEndian.PutUint64(head[8:16], uint64(compressed.Len())) // #nosec G115 -- a length is never negative.
	binary.BigEndian.PutUint64(head[16:24], uint64(len(toc)))        // #nosec G115 -- a length is never negative.
	binary.BigEndian.PutUint32(head[24:28], algorithmID)
	out.Write(head[:])
	layout.TOCStart, layout.TOCLength = out.Len(), compressed.Len()
	out.Write(compressed.Bytes())
	layout.HeapStart = out.Len()
	out.Write(sum)
	layout.SignatureOffset, layout.SignatureLength = digestSize, signatureSize
	out.Write(signature)
	out.Write(heap.Bytes())
	out.Write(p.Trailing)
	return out.Bytes(), layout, nil
}

// RawArchive wraps an arbitrary table of contents, compressed at level, in
// a xar header with a correct SHA-1 table of contents checksum at heap offset
// 0 and nothing else. It exercises the verifier's parse bounds.
func RawArchive(toc []byte, level int) ([]byte, error) {
	return PaddedRawArchive(toc, level, 0)
}

// PaddedRawArchive is RawArchive with padding zero bytes appended after the
// zlib stream inside the table of contents' compressed length.
func PaddedRawArchive(toc []byte, level, padding int) ([]byte, error) {
	var compressed bytes.Buffer
	writer, err := zlib.NewWriterLevel(&compressed, level)
	if err != nil {
		return nil, err
	}
	_, _ = writer.Write(toc)
	if err := writer.Close(); err != nil {
		return nil, err
	}
	compressed.Write(make([]byte, padding))
	sum := sha1.Sum(compressed.Bytes()) // #nosec G401 -- reproduces the xar SHA-1 form.
	var out bytes.Buffer
	var head [28]byte
	copy(head[:4], "xar!")
	binary.BigEndian.PutUint16(head[4:6], 28)
	binary.BigEndian.PutUint16(head[6:8], 1)
	binary.BigEndian.PutUint64(head[8:16], uint64(compressed.Len())) // #nosec G115 -- a length is never negative.
	binary.BigEndian.PutUint64(head[16:24], uint64(len(toc)))        // #nosec G115 -- a length is never negative.
	binary.BigEndian.PutUint32(head[24:28], 1)
	out.Write(head[:])
	out.Write(compressed.Bytes())
	out.Write(sum[:])
	return out.Bytes(), nil
}

// PayloadEntry is one inert member of a files-only payload. A directory's mode
// carries its type bits; a mode without type bits is a regular file.
type PayloadEntry struct {
	Name           string
	Mode, UID, GID int
	Data           []byte
}

// FilesPayload writes entries as pkgbuild's default payload: a gzip-compressed
// POSIX portable cpio archive.
func FilesPayload(entries ...PayloadEntry) []byte {
	var out bytes.Buffer
	writer := gzip.NewWriter(&out)
	write := func(e PayloadEntry) {
		if e.Mode&0o170000 == 0 {
			e.Mode |= 0o100000
		}
		_, _ = fmt.Fprintf(writer, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00", 0, 0, e.Mode, e.UID, e.GID, 1, 0, 0, len(e.Name)+1, len(e.Data), e.Name)
		_, _ = writer.Write(e.Data)
	}
	for _, e := range entries {
		write(e)
	}
	write(PayloadEntry{Name: "TRAILER!!!"})
	_ = writer.Close()
	return out.Bytes()
}

// StapledTicket is a synthetic stand-in, size bytes in all, for what Apple's
// stapler appends after the heap: a 16-byte opening trailer ("t8lr", version
// 1, type 1, length 0, little-endian), a ticket starting "s8ch" and filled
// with inert bytes, and a 16-byte closing trailer (type 2, the ticket's
// length). size must be at least 36.
func StapledTicket(size int) []byte {
	out := make([]byte, size)
	ticket := size - 32
	copy(out, "t8lr")
	binary.LittleEndian.PutUint16(out[4:6], 1)
	binary.LittleEndian.PutUint16(out[6:8], 1)
	for i := 16; i < size-16; i++ {
		out[i] = 0x5a
	}
	copy(out[16:], "s8ch")
	closing := out[size-16:]
	copy(closing, "t8lr")
	binary.LittleEndian.PutUint16(closing[4:6], 1)
	binary.LittleEndian.PutUint16(closing[6:8], 2)
	binary.LittleEndian.PutUint64(closing[8:16], uint64(ticket)) // #nosec G115 -- a length is never negative.
	return out
}

// ProductbuildDistribution is a Distribution as productbuild writes it: the
// component's bundle versions and must-close apps inside root pkg-refs, a
// choice naming it, and one root pkg-ref locating it in the archive.
func ProductbuildDistribution(p Package) []byte {
	id, bundle := xmlEscape(p.Identifier), xmlEscape(p.BundleID)
	return []byte(`<?xml version="1.0" encoding="utf-8"?><installer-gui-script minSpecVersion="2">` +
		`<pkg-ref id="` + id + `"><bundle-version><bundle CFBundleShortVersionString="` + xmlEscape(p.ShortVersion) + `" CFBundleVersion="` + xmlEscape(p.BundleVersion) + `" id="` + bundle + `" path="Example.app"/></bundle-version></pkg-ref>` +
		`<pkg-ref id="` + id + `"><must-close><app id="` + bundle + `"/></must-close></pkg-ref>` +
		`<choices-outline><line choice="default"><line choice="` + id + `"/></line></choices-outline><choice id="default"/>` +
		`<choice id="` + id + `" visible="false"><pkg-ref id="` + id + `"/></choice>` +
		`<pkg-ref id="` + id + `" version="` + xmlEscape(p.Version) + `" onConclusion="none">#Example.pkg</pkg-ref></installer-gui-script>`)
}

// PackageInfoDocument is the PackageInfo document Build writes for p.
func PackageInfoDocument(p Package) []byte { return packageInfo(p) }

func packageInfo(p Package) []byte {
	bundle := ""
	if !p.OmitBundle && p.PkgbuildLayout {
		bundle = fmt.Sprintf(`<bundle path="./Example.app" id="%s" CFBundleShortVersionString="%s" CFBundleVersion="%s"/><bundle-version><bundle id="%s"/></bundle-version><upgrade-bundle><bundle id="%s"/></upgrade-bundle><update-bundle/><atomic-update-bundle/><strict-identifier><bundle id="%s"/></strict-identifier><relocate><bundle id="%s"/></relocate>`,
			xmlEscape(p.BundleID), xmlEscape(p.ShortVersion), xmlEscape(p.BundleVersion), xmlEscape(p.BundleID), xmlEscape(p.BundleID), xmlEscape(p.BundleID), xmlEscape(p.BundleID))
	} else if !p.OmitBundle {
		bundle = fmt.Sprintf(`<bundle-version><bundle id="%s" CFBundleIdentifier="%s" path="./Applications/Example.app" CFBundleShortVersionString="%s" CFBundleVersion="%s"/></bundle-version>`,
			xmlEscape(p.BundleID), xmlEscape(p.BundleID), xmlEscape(p.ShortVersion), xmlEscape(p.BundleVersion))
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?><pkg-info format-version="2" identifier="%s" version="%s" install-location="/" auth="root"><payload numberOfFiles="1" installKBytes="1"/>%s</pkg-info>`,
		xmlEscape(p.Identifier), xmlEscape(p.Version), bundle))
}

func xmlEscape(value string) string {
	var buffer bytes.Buffer
	_ = xml.EscapeText(&buffer, []byte(value))
	return buffer.String()
}
