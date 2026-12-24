// Package flatpkg verifies a signed macOS flat installer package (a xar
// archive) without executing anything in it. It reads the archive through a
// bounded io.ReaderAt, checks the table of contents digest, the RSA signature
// over that digest, the certificate chain against an explicit trust policy, and
// every archived file and extended attribute digest, then reads the one
// component PackageInfo for the installer identity and the intended app bundle.
//
// Signature and chain checks use the Go standard library (crypto/rsa and
// crypto/x509); this package only locates the signed bytes. A verdict is only
// returned when every check passes. Revocation is not checked (the verifier is
// isolated from the network) and the RSA xar signature carries no signing time,
// so the chain must be valid at verification time; both limits are recorded in
// the verdict for the catalogue's qualification record.
package flatpkg

import (
	"bytes"
	"cmp"
	"compress/bzip2"
	"compress/zlib"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- xar table of contents and file digests use SHA-1; the signature binds it.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"hash"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
)

// VerifierVersion names this verifier's rules in every verdict.
const VerifierVersion = "flatpkg.v1"

// Version fields an item can select for its inventory target.
const (
	ShortVersionField  = "CFBundleShortVersionString"
	BundleVersionField = "CFBundleVersion"
)

// Resource bounds. They bound parsing memory and work on untrusted input; they
// are server safety limits, not protocol values.
const (
	maxHeaderBytes        = 64
	maxTOCCompressedBytes = 4 << 20
	maxTOCBytes           = 16 << 20
	// A table of contents may inflate to at most this many times its
	// compressed size, plus a small allowance for tiny documents.
	maxTOCInflateRatio     = 64
	maxTOCInflateAllowance = 64 << 10
	// Flat package tables of contents list the archive's own members (the
	// Distribution, a component's PackageInfo, Bom, Payload, Scripts and
	// resources), not the payload's files, so these are generous.
	maxFiles       = 10000
	maxTOCElements = 200000
	// Lexical bounds, enforced byte by byte before any tokeniser allocates:
	// attributes on one element and in the whole document, the length of
	// one tag, and the length of one text, comment or CDATA run.
	maxAttributesPerElement = 64
	maxTOCAttributes        = 100000
	maxTagBytes             = 64 << 10
	maxTextTokenBytes       = 256 << 10
	maxDepth                = 32
	maxSignatureBytes       = 2048
	maxCertificates         = 8
	maxCertificateBytes     = 16 << 10
	maxMetadataBytes        = 1 << 20
	maxTextBytes            = 255
)

// Apple certificate extensions for Developer ID Installer signing: the leaf
// carries the installer marker and its issuing Developer ID Certification
// Authority carries the intermediate marker. They are handled here, so a
// critical marking does not make the standard chain check refuse them.
var (
	oidDeveloperIDInstaller    = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 1, 14}
	oidDeveloperIDIntermediate = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 6}
	// oidDeveloperIDInstallerEKU is the extended key usage Apple's own
	// Developer ID Installer policy requires (SecPolicyCreateDeveloperIDInstaller
	// in Apple's Security framework source).
	oidDeveloperIDInstallerEKU = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 4, 13}
	teamIdentifierPattern      = regexp.MustCompile(`^[A-Z0-9]{10}$`)
)

// Refusal reasons. A refusal carries only its reason, never input text.
const (
	ReasonFormat    = "format"
	ReasonIntegrity = "integrity"
	ReasonSignature = "signature"
	ReasonTrust     = "trust"
	ReasonPublisher = "publisher"
	ReasonIdentity  = "identity"
	ReasonTarget    = "target"
)

// ErrRefused is wrapped by every Refusal.
var ErrRefused = errors.New("flat package refused")

// Refusal is a closed verification failure.
type Refusal struct{ Reason string }

func (r Refusal) Error() string { return "flat package refused: " + r.Reason }
func (r Refusal) Unwrap() error { return ErrRefused }

func refuse(reason string) error { return Refusal{Reason: reason} }

// ReasonOf returns the refusal reason of err, or "" when err is not a refusal.
func ReasonOf(err error) string {
	var refusal Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason
	}
	return ""
}

// TrustPolicy is the deployment's trust decision. Roots are the only trust
// anchors; Teams are the approved Developer ID team identifiers. Neither comes
// from an upload. Intermediates, when set, are issuing certificates the
// verifier may use beside those the package carries; they are never anchors,
// so every path still ends at a root.
type TrustPolicy struct {
	Version       string
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
	Teams         map[string]bool
}

// Usable reports whether the policy can admit anything.
func (p TrustPolicy) Usable() bool {
	return p.Roots != nil && len(p.Teams) > 0 && p.Version != "" && len(p.Version) <= maxTextBytes
}

// Target is the item's inventory target: the app bundle the package must
// carry and which of its version fields inventory reports.
type Target struct {
	BundleIdentifier string
	VersionField     string
}

// Verdict is a positive verification. Every field comes from the verified
// bytes or the policy, never from a request.
type Verdict struct {
	InstallerIdentifier string
	InstallerVersion    string
	// DistributionMinimum is the signed install floor, empty when unknown.
	DistributionMinimum    string
	TargetBundleIdentifier string
	TargetVersion          string
	// TargetShortVersion is the target bundle's short version, empty when the
	// package names none.
	TargetShortVersion string
	SignerTeamID       string
	SignerCommonName   string
	SignerLeafSHA256   [sha256.Size]byte
	TOCChecksum        string
	PolicyVersion      string
	VerifierVersion    string
	VerifiedAt         time.Time
	// Revocation and SigningTime state what this verifier could not establish.
	Revocation  string
	SigningTime string
}

type header struct {
	tocCompressed   uint64
	tocUncompressed uint64
	algorithm       string
	size            uint16
}

type tocDocument struct {
	XMLName xml.Name `xml:"xar"`
	TOC     struct {
		Checksum   *heapRef    `xml:"checksum"`
		Signature  *signature  `xml:"signature"`
		XSignature []signature `xml:"x-signature"`
		Files      []tocFile   `xml:"file"`
	} `xml:"toc"`
}

type heapRef struct {
	Style  string `xml:"style,attr"`
	Offset string `xml:"offset"`
	Size   string `xml:"size"`
}

type signature struct {
	Style        string   `xml:"style,attr"`
	Offset       string   `xml:"offset"`
	Size         string   `xml:"size"`
	Certificates []string `xml:"KeyInfo>X509Data>X509Certificate"`
}

type tocFile struct {
	ID    string     `xml:"id,attr"`
	Name  []string   `xml:"name"`
	Type  string     `xml:"type"`
	Data  *fileData  `xml:"data"`
	EA    []eaExtent `xml:"ea"`
	Files []tocFile  `xml:"file"`
}

// An extended attribute only contributes a stored extent and its digest. Do
// not read its name, encoding or extracted representation. Slices retain
// repeats so an ambiguous declaration cannot silently overwrite a field.
type eaExtent struct {
	XMLName  xml.Name
	Offset   []eaField `xml:"offset"`
	Length   []eaField `xml:"length"`
	Archived []eaField `xml:"archived-checksum"`
}

type eaField struct {
	XMLName  xml.Name
	Value    string     `xml:",chardata"`
	Attrs    []xml.Attr `xml:",any,attr"`
	Children []struct{} `xml:",any"`
}

func (e eaExtent) archivedRegion() (region, digestText, error) {
	if e.XMLName.Space != "" || len(e.Offset) != 1 || len(e.Length) != 1 || len(e.Archived) != 1 {
		return region{}, digestText{}, refuse(ReasonFormat)
	}
	offset, length, checksum := e.Offset[0], e.Length[0], e.Archived[0]
	for _, f := range []eaField{offset, length, checksum} {
		if f.XMLName.Space != "" || len(f.Children) != 0 {
			return region{}, digestText{}, refuse(ReasonFormat)
		}
	}
	if len(offset.Attrs) != 0 || len(length.Attrs) != 0 || len(checksum.Attrs) != 1 ||
		checksum.Attrs[0].Name != (xml.Name{Local: "style"}) {
		return region{}, digestText{}, refuse(ReasonFormat)
	}
	ref, err := parseRef(offset.Value, length.Value)
	if err != nil || ref.length == 0 {
		return region{}, digestText{}, refuse(ReasonFormat)
	}
	return ref, digestText{Style: checksum.Attrs[0].Value, Value: checksum.Value}, nil
}

type fileData struct {
	Offset   string `xml:"offset"`
	Size     string `xml:"size"`
	Length   string `xml:"length"`
	Encoding struct {
		Style string `xml:"style,attr"`
	} `xml:"encoding"`
	Archived  digestText `xml:"archived-checksum"`
	Extracted digestText `xml:"extracted-checksum"`
}

type digestText struct {
	Style string `xml:"style,attr"`
	Value string `xml:",chardata"`
}

type region struct{ offset, length uint64 }

type archive struct {
	source    io.ReaderAt
	size      uint64
	heapStart uint64
	heapSize  uint64
}

// Verify checks the archive in source (exactly size bytes) against policy and
// target at time now. It returns a Verdict only when every check passes; any
// other outcome is a Refusal or a read error.
func Verify(source io.ReaderAt, size int64, policy TrustPolicy, target Target, now time.Time) (Verdict, error) {
	return verify(source, size, policy, &target, now, func(_ archive, _ []flatFile, info pkgInfoDocument) (Verdict, error) {
		return packageIdentity(info, target)
	})
}

// BundleMetadata is a selectable inventory identity read from signed PackageInfo.
type BundleMetadata struct {
	BundleIdentifier string `json:"bundleIdentifier"`
	ShortVersion     string `json:"shortVersion"`
	BuildVersion     string `json:"buildVersion"`
}

// Inspect applies the full archive verification before exposing package metadata.
func Inspect(source io.ReaderAt, size int64, policy TrustPolicy, now time.Time) (Verdict, []BundleMetadata, error) {
	var choices []BundleMetadata
	verdict, err := verify(source, size, policy, nil, now, func(_ archive, _ []flatFile, info pkgInfoDocument) (Verdict, error) {
		if !validText(info.Identifier) || !validText(info.Version) {
			return Verdict{}, refuse(ReasonIdentity)
		}
		definitions := bundleDefinitions(info)
		counts := make(map[string]int)
		for _, bundle := range definitions {
			counts[bundle.ID]++
		}
		for _, bundle := range definitions {
			if counts[bundle.ID] != 1 || !validText(bundle.ID) {
				continue
			}
			choice := BundleMetadata{BundleIdentifier: bundle.ID}
			if validText(bundle.ShortVersion) {
				choice.ShortVersion = bundle.ShortVersion
			}
			if validText(bundle.Version) {
				choice.BuildVersion = bundle.Version
			}
			if choice.ShortVersion != "" || choice.BuildVersion != "" {
				choices = append(choices, choice)
			}
		}
		if len(choices) == 0 {
			return Verdict{}, refuse(ReasonTarget)
		}
		return Verdict{InstallerIdentifier: info.Identifier, InstallerVersion: info.Version}, nil
	})
	return verdict, choices, err
}

func verify(source io.ReaderAt, size int64, policy TrustPolicy, target *Target, now time.Time, identify func(archive, []flatFile, pkgInfoDocument) (Verdict, error)) (Verdict, error) {
	if source == nil || size <= 0 || now.IsZero() {
		return Verdict{}, refuse(ReasonFormat)
	}
	if !policy.Usable() {
		return Verdict{}, refuse(ReasonTrust)
	}
	if target != nil && (!validText(target.BundleIdentifier) || (target.VersionField != ShortVersionField && target.VersionField != BundleVersionField)) {
		return Verdict{}, refuse(ReasonTarget)
	}
	head, err := readHeader(source, size)
	if err != nil {
		return Verdict{}, err
	}
	a := archive{source: source, size: uint64(size), heapStart: uint64(head.size) + head.tocCompressed} // #nosec G115 -- size > 0 checked above.
	if a.heapStart > a.size {
		return Verdict{}, refuse(ReasonFormat)
	}
	a.heapSize = a.size - a.heapStart
	compressed := make([]byte, head.tocCompressed)
	if _, err := source.ReadAt(compressed, int64(head.size)); err != nil {
		return Verdict{}, refuse(ReasonFormat)
	}
	hashID, err := algorithmHash(head.algorithm)
	if err != nil {
		return Verdict{}, err
	}
	// xar records the table of contents digest at heap offset 0. Check it
	// before inflating anything; the parsed checksum element must agree.
	checksumRef := region{offset: 0, length: uint64(hashID.Size())} // #nosec G115 -- a digest size is a small positive constant.
	tocDigest := digest(hashID, compressed)
	recorded, err := a.heap(checksumRef)
	if err != nil {
		return Verdict{}, err
	}
	if subtle.ConstantTimeCompare(tocDigest, recorded) != 1 {
		return Verdict{}, refuse(ReasonIntegrity)
	}
	tocLexer := newLexer(ReasonFormat, maxTOCElements, maxTOCAttributes)
	toc, err := inflate(compressed, head.tocUncompressed, tocLexer)
	if err != nil {
		return Verdict{}, err
	}
	if err := tocLexer.done(); err != nil {
		return Verdict{}, err
	}
	if err := scanTOC(toc); err != nil {
		return Verdict{}, err
	}
	var doc tocDocument
	if err := xml.Unmarshal(toc, &doc); err != nil {
		return Verdict{}, refuse(ReasonFormat)
	}
	checksum := doc.TOC.Checksum
	if checksum == nil || strings.ToLower(checksum.Style) != head.algorithm {
		return Verdict{}, refuse(ReasonFormat)
	}
	if parsed, err := parseRef(checksum.Offset, checksum.Size); err != nil || parsed != checksumRef {
		return Verdict{}, refuse(ReasonFormat)
	}
	regions := []region{checksumRef}

	sig := doc.TOC.Signature
	if sig == nil || sig.Style != "RSA" {
		return Verdict{}, refuse(ReasonSignature)
	}
	sigRef, err := parseRef(sig.Offset, sig.Size)
	if err != nil || sigRef.length == 0 || sigRef.length > maxSignatureBytes {
		return Verdict{}, refuse(ReasonFormat)
	}
	regions = append(regions, sigRef)
	for _, extra := range doc.TOC.XSignature {
		ref, err := parseRef(extra.Offset, extra.Size)
		if err != nil {
			return Verdict{}, err
		}
		regions = append(regions, ref)
	}
	// Settle the whole layout - every region in bounds, none overlapping, no
	// gap - from the signed table of contents alone, before the signature or
	// any member is read or hashed.
	files, err := flatten(doc.TOC.Files)
	if err != nil {
		return Verdict{}, err
	}
	type member struct {
		ref  region
		want digestText
	}
	var members []member
	data := make([]region, len(files))
	for i, f := range files {
		if f.data == nil {
			continue
		}
		ref, err := parseRef(f.data.Offset, f.data.Length)
		if err != nil {
			return Verdict{}, err
		}
		data[i] = ref
		regions = append(regions, ref)
		members = append(members, member{ref: ref, want: f.data.Archived})
	}
	listed := make(map[region]digestText, len(members))
	for _, m := range members {
		listed[m.ref] = m.want
	}
	stored := sortedRegions(regions)
	for i, f := range files {
		attributes := make([]member, len(f.ea))
		misplaced := false
		for j, ea := range f.ea {
			ref, want, err := ea.archivedRegion()
			if err != nil {
				return Verdict{}, err
			}
			attributes[j] = member{ref: ref, want: want}
			misplaced = misplaced || overlaps(stored, ref)
		}
		if misplaced && f.data != nil {
			// Apple's tools can write a member's attributes straight after its
			// data, in this order, and declare offsets that fall inside other
			// members. Take the place they are stored in. Nothing is let
			// through by it: contiguous still needs every byte covered once,
			// and each attribute must match its own signed checksum there.
			next := data[i].offset + data[i].length
			for j := range attributes {
				attributes[j].ref.offset = next
				next += attributes[j].ref.length
			}
		}
		for _, attribute := range attributes {
			regions = append(regions, attribute.ref)
		}
		members = append(members, attributes...)
	}
	// Apple's productbuild can store a resource twice in a row and list only
	// the second copy. Count the first copy as a member too: contiguous still
	// needs every byte covered once, and the copy must match the signed
	// checksum of the member it repeats, so no byte escapes the signature.
	var next uint64
	for _, r := range sortedRegions(regions) {
		if r.offset > next {
			copied := region{offset: next, length: r.offset - next}
			if want, ok := listed[r]; ok && copied.length == r.length {
				regions = append(regions, copied)
				members = append(members, member{ref: copied, want: want})
			}
		}
		next = r.offset + r.length
	}
	if err := a.contiguous(regions); err != nil {
		return Verdict{}, err
	}
	signatureBytes, err := a.heap(sigRef)
	if err != nil {
		return Verdict{}, err
	}
	chain, err := parseCertificates(sig.Certificates)
	if err != nil {
		return Verdict{}, err
	}
	leaf := chain[0]
	publicKey, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || !suppliedkey.Supported(publicKey) {
		return Verdict{}, refuse(ReasonSignature)
	}
	// xar signs a PKCS #1 v1.5 DigestInfo of the table of contents digest.
	if err := rsa.VerifyPKCS1v15(publicKey, hashID, tocDigest, signatureBytes); err != nil {
		return Verdict{}, refuse(ReasonSignature)
	}
	team, err := verifyChain(chain, policy, now)
	if err != nil {
		return Verdict{}, err
	}

	for _, m := range members {
		if err := a.checkArchived(m.ref, m.want); err != nil {
			return Verdict{}, err
		}
	}
	info, err := a.packageInfo(files)
	if err != nil {
		return Verdict{}, err
	}
	identity, err := identify(a, files, info)
	if err != nil {
		return Verdict{}, err
	}
	identity.DistributionMinimum = info.distributionMinimum
	identity.SignerTeamID = team
	identity.SignerCommonName = leaf.Subject.CommonName
	identity.SignerLeafSHA256 = sha256.Sum256(leaf.Raw)
	identity.TOCChecksum = head.algorithm
	identity.PolicyVersion = policy.Version
	identity.VerifierVersion = VerifierVersion
	identity.VerifiedAt = now.UTC()
	identity.Revocation = "not-checked"
	identity.SigningTime = "not-asserted"
	return identity, nil
}

func readHeader(source io.ReaderAt, size int64) (header, error) {
	var raw [maxHeaderBytes]byte
	n, err := source.ReadAt(raw[:], 0)
	if n < 28 || (err != nil && !errors.Is(err, io.EOF)) {
		return header{}, refuse(ReasonFormat)
	}
	if string(raw[:4]) != "xar!" {
		return header{}, refuse(ReasonFormat)
	}
	h := header{
		size:            binary.BigEndian.Uint16(raw[4:6]),
		tocCompressed:   binary.BigEndian.Uint64(raw[8:16]),
		tocUncompressed: binary.BigEndian.Uint64(raw[16:24]),
	}
	if binary.BigEndian.Uint16(raw[6:8]) != 1 || h.size < 28 || int(h.size) > n || int64(h.size) > size {
		return header{}, refuse(ReasonFormat)
	}
	if h.tocCompressed == 0 || h.tocCompressed > maxTOCCompressedBytes || h.tocUncompressed == 0 || h.tocUncompressed > maxTOCBytes ||
		h.tocUncompressed > h.tocCompressed*maxTOCInflateRatio+maxTOCInflateAllowance {
		return header{}, refuse(ReasonFormat)
	}
	switch id := binary.BigEndian.Uint32(raw[24:28]); {
	case id == 1 && h.size == 28:
		h.algorithm = "sha1"
	case id == 3 && h.size == 28:
		h.algorithm = "sha256"
	case id == 3:
		// A named algorithm follows the fixed header, NUL terminated.
		name, _, found := bytes.Cut(raw[28:h.size], []byte{0})
		if !found || (string(name) != "sha256" && string(name) != "sha512") {
			return header{}, refuse(ReasonFormat)
		}
		h.algorithm = string(name)
	case id == 4 && h.size == 28:
		h.algorithm = "sha512"
	default:
		// None and MD5 cannot bind a signature.
		return header{}, refuse(ReasonIntegrity)
	}
	return h, nil
}

func algorithmHash(name string) (crypto.Hash, error) {
	switch strings.ToLower(name) {
	case "sha1":
		return crypto.SHA1, nil
	case "sha256":
		return crypto.SHA256, nil
	case "sha512":
		return crypto.SHA512, nil
	default:
		return 0, refuse(ReasonIntegrity)
	}
}

func newHash(id crypto.Hash) hash.Hash {
	switch id {
	case crypto.SHA1:
		return sha1.New() // #nosec G401 -- see the import note.
	case crypto.SHA512:
		return sha512.New()
	default:
		return sha256.New()
	}
}

func digest(id crypto.Hash, data []byte) []byte {
	h := newHash(id)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// inflate decodes a zlib stream of exactly want bytes. The stream must end
// exactly at the end of compressed: trailing bytes are refused. It streams the
// whole document through a counting pass first, into scan when one is given,
// so an oversized, padded or lexically hostile document is refused before it
// is held in memory; only then is it decoded into a buffer.
func inflate(compressed []byte, want uint64, scan io.Writer) ([]byte, error) {
	if err := inflatePass(compressed, want, scan); err != nil {
		return nil, err
	}
	out := bytes.NewBuffer(make([]byte, 0, want))
	if err := inflatePass(compressed, want, out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type boundedWriter struct {
	next    io.Writer
	limit   uint64
	written uint64
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > w.limit-w.written {
		return 0, refuse(ReasonFormat)
	}
	w.written += uint64(len(p))
	if w.next == nil {
		return len(p), nil
	}
	return w.next.Write(p)
}

// unbzip2 decodes a bzip2 member of exactly want bytes, refusing any byte
// past it and any input left after the stream.
func unbzip2(compressed []byte, want uint64) ([]byte, error) {
	source := bytes.NewReader(compressed)
	out := bytes.NewBuffer(make([]byte, 0, want))
	sink := &boundedWriter{next: out, limit: want}
	if _, err := io.Copy(sink, bzip2.NewReader(source)); err != nil { // #nosec G110 -- sink refuses any byte past want.
		if ReasonOf(err) != "" {
			return nil, err
		}
		return nil, refuse(ReasonFormat)
	}
	if sink.written != want || source.Len() != 0 || secondBzip2Stream(compressed) {
		return nil, refuse(ReasonFormat)
	}
	return out.Bytes(), nil
}

// secondBzip2Stream reports whether compressed holds a stream header anywhere
// after its first byte. The decoder silently continues into a concatenated
// stream only at a byte-aligned header ("BZh", a level digit and the block or
// end-of-stream magic), so a member with two streams always matches; a chance
// match inside one stream only refuses it.
func secondBzip2Stream(compressed []byte) bool {
	block, end := []byte{0x31, 0x41, 0x59, 0x26, 0x53, 0x59}, []byte{0x17, 0x72, 0x45, 0x38, 0x50, 0x90}
	for at := 1; at+10 <= len(compressed); at++ {
		if string(compressed[at:at+3]) == "BZh" && compressed[at+3] >= '1' && compressed[at+3] <= '9' &&
			(bytes.Equal(compressed[at+4:at+10], block) || bytes.Equal(compressed[at+4:at+10], end)) {
			return true
		}
	}
	return false
}

func inflatePass(compressed []byte, want uint64, next io.Writer) error {
	source := bytes.NewReader(compressed)
	reader, err := zlib.NewReader(source)
	if err != nil {
		return refuse(ReasonFormat)
	}
	defer func() { _ = reader.Close() }()
	sink := &boundedWriter{next: next, limit: want}
	if _, err := io.Copy(sink, reader); err != nil { // #nosec G110 -- sink refuses any byte past want.
		if ReasonOf(err) != "" {
			return err
		}
		return refuse(ReasonFormat)
	}
	// bytes.Reader is a flate.Reader, so zlib consumed exactly its stream and
	// checksum: anything left is padding outside the stream.
	if sink.written != want || source.Len() != 0 {
		return refuse(ReasonFormat)
	}
	return nil
}

// lexer bounds an XML document byte by byte, across writes, without
// allocating: elements, attributes per element and in total, tag length and
// text run length. It refuses directives and DTDs. Well-formedness is left to
// encoding/xml, which only runs on a document that passed.
type lexer struct {
	reason        string
	maxElements   int
	maxAttributes int
	state         lexState
	quote         byte
	run           int
	tail          [8]byte
	tailLen       int
	elements      int
	attributes    int
	tagAttributes int
	err           error
}

type lexState uint8

const (
	lexText lexState = iota
	lexOpen
	lexBang
	lexTag
	lexQuote
	lexComment
	lexCDATA
	lexInstruction
)

func newLexer(reason string, maxElements, maxAttributes int) *lexer {
	return &lexer{reason: reason, maxElements: maxElements, maxAttributes: maxAttributes}
}

func (l *lexer) fail() (int, error) {
	l.err = refuse(l.reason)
	return 0, l.err
}

func (l *lexer) remember(c byte) {
	if l.tailLen == len(l.tail) {
		copy(l.tail[:], l.tail[1:])
		l.tailLen--
	}
	l.tail[l.tailLen] = c
	l.tailLen++
}

func (l *lexer) endsWith(s string) bool {
	return l.tailLen >= len(s) && string(l.tail[l.tailLen-len(s):l.tailLen]) == s
}

func (l *lexer) Write(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	for _, c := range p {
		l.run++
		switch l.state {
		case lexText:
			if c == '<' {
				l.state, l.run, l.tailLen = lexOpen, 1, 0
			} else if l.run > maxTextTokenBytes {
				return l.fail()
			}
		case lexOpen:
			switch c {
			case '!':
				l.state = lexBang
				l.tailLen = 0
			case '?':
				l.state = lexInstruction
			case '/':
				l.state, l.tagAttributes = lexTag, 0
			default:
				l.elements++
				if l.elements > l.maxElements {
					return l.fail()
				}
				l.state, l.tagAttributes = lexTag, 0
			}
		case lexBang:
			l.remember(c)
			switch {
			case l.endsWith("--") && l.tailLen == 2:
				l.state, l.tailLen = lexComment, 0
			case l.endsWith("[CDATA[") && l.tailLen == 7:
				l.state, l.tailLen = lexCDATA, 0
			case l.tailLen >= 7 || (l.tailLen == 1 && c != '-' && c != '['):
				// <!DOCTYPE, <!ENTITY and other directives.
				return l.fail()
			}
		case lexTag:
			switch c {
			case '"', '\'':
				l.state, l.quote = lexQuote, c
			case '=':
				l.tagAttributes++
				l.attributes++
				if l.tagAttributes > maxAttributesPerElement || l.attributes > l.maxAttributes {
					return l.fail()
				}
			case '>':
				l.state, l.run = lexText, 0
				continue
			}
			if l.run > maxTagBytes {
				return l.fail()
			}
		case lexQuote:
			if c == l.quote {
				l.state = lexTag
			}
			if l.run > maxTagBytes {
				return l.fail()
			}
		case lexComment, lexCDATA, lexInstruction:
			l.remember(c)
			if (l.state == lexComment && l.endsWith("-->")) || (l.state == lexCDATA && l.endsWith("]]>")) || (l.state == lexInstruction && l.endsWith("?>")) {
				l.state, l.run = lexText, 0
				continue
			}
			if l.run > maxTextTokenBytes {
				return l.fail()
			}
		}
	}
	return len(p), nil
}

// done reports whether the document ended outside any markup.
func (l *lexer) done() error {
	if l.err != nil {
		return l.err
	}
	if l.state != lexText {
		return refuse(l.reason)
	}
	return nil
}

func scanTOC(toc []byte) error {
	return scanDocument(toc, "xar", ReasonFormat, maxDepth*2, maxFiles)
}

// scanDocument validates the whole lexically bounded document before any
// field decoding. Token checks matching tags; this pass also enforces the
// document boundary, expected root, depth and (for the TOC) file count.
func scanDocument(document []byte, root, reason string, depthLimit, fileLimit int) error {
	document = bytes.TrimPrefix(document, []byte("\xef\xbb\xbf"))
	decoder := xml.NewDecoder(bytes.NewReader(document))
	seenRoot := false
	files, depth := 0, 0
	for {
		start := decoder.InputOffset()
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) && seenRoot && depth == 0 {
			return nil
		}
		if err != nil {
			return refuse(reason)
		}
		switch t := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				if seenRoot || t.Name != (xml.Name{Local: root}) {
					return refuse(reason)
				}
				seenRoot = true
			}
			depth++
			if depth > depthLimit {
				return refuse(reason)
			}
			if fileLimit > 0 && t.Name.Local == "file" {
				files++
				if files > fileLimit {
					return refuse(reason)
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			// Check source bytes, not decoded text: neither CDATA nor a
			// character reference is whitespace outside the root element.
			if depth == 0 && len(bytes.Trim(document[start:decoder.InputOffset()], " \t\r\n")) != 0 {
				return refuse(reason)
			}
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml") && (t.Target != "xml" || start != 0) {
				return refuse(reason)
			}
		case xml.Directive:
			return refuse(reason)
		}
	}
}

func parseRef(offsetText, lengthText string) (region, error) {
	offset, okOffset := parseUint(offsetText)
	length, okLength := parseUint(lengthText)
	if !okOffset || !okLength {
		return region{}, refuse(ReasonFormat)
	}
	return region{offset: offset, length: length}, nil
}

func parseUint(text string) (uint64, bool) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 19 || (len(text) > 1 && text[0] == '0') {
		return 0, false
	}
	var value uint64
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, false
		}
		value = value*10 + uint64(c-'0')
	}
	return value, value <= 1<<62
}

func (a archive) heap(r region) ([]byte, error) {
	if r.length > a.heapSize || r.offset > a.heapSize-r.length {
		return nil, refuse(ReasonFormat)
	}
	out := make([]byte, r.length)
	if _, err := a.source.ReadAt(out, int64(a.heapStart+r.offset)); err != nil && (!errors.Is(err, io.EOF) || r.length != 0) { // #nosec G115 -- bounded by the archive size.
		return nil, refuse(ReasonFormat)
	}
	return out, nil
}

func (a archive) checkArchived(r region, want digestText) error {
	if r.length > a.heapSize || r.offset > a.heapSize-r.length {
		return refuse(ReasonFormat)
	}
	id, err := algorithmHash(want.Style)
	if err != nil {
		return err
	}
	expected, err := hex.DecodeString(strings.TrimSpace(want.Value))
	if err != nil || len(expected) != id.Size() {
		return refuse(ReasonFormat)
	}
	h := newHash(id)
	section := io.NewSectionReader(a.source, int64(a.heapStart+r.offset), int64(r.length)) // #nosec G115 -- bounded by the archive size.
	if copied, err := io.Copy(h, section); err != nil || uint64(copied) != r.length {      // #nosec G115 -- copied is non-negative.
		return refuse(ReasonFormat)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), expected) != 1 {
		return refuse(ReasonIntegrity)
	}
	return nil
}

func sortedRegions(regions []region) []region {
	sorted := slices.Clone(regions)
	slices.SortFunc(sorted, func(x, y region) int { return cmp.Compare(x.offset, y.offset) })
	return sorted
}

// overlaps reports whether r shares a byte with one of sorted, which do not
// overlap each other in any archive contiguous accepts.
func overlaps(sorted []region, r region) bool {
	after, _ := slices.BinarySearchFunc(sorted, r.offset, func(s region, offset uint64) int { return cmp.Compare(s.offset, offset) })
	return after < len(sorted) && sorted[after].offset-r.offset < r.length ||
		after > 0 && r.offset-sorted[after-1].offset < sorted[after-1].length
}

// contiguous requires the regions, taken from the signed table of contents, to
// cover every heap byte exactly once, so no unchecked bytes ride along with a
// verdict. It reads no archive bytes: Verify calls it before any signature or
// member content is read or hashed.
func (a archive) contiguous(regions []region) error {
	var next uint64
	for _, r := range sortedRegions(regions) {
		if r.offset != next || r.length > a.heapSize || r.offset > a.heapSize-r.length {
			return refuse(ReasonIntegrity)
		}
		next = r.offset + r.length
	}
	if next != a.heapSize && !a.stapledTicket(next) {
		return refuse(ReasonIntegrity)
	}
	return nil
}

// A notarised package carries the ticket Apple's stapler appends after the
// heap, outside the signed table of contents: a 16-byte opening trailer, the
// ticket, and a 16-byte closing trailer that ends the file. Each trailer is
// the magic "t8lr", then little-endian a uint16 version (1), a uint16 type
// (1 opens, 2 closes) and a uint64 length: 0 when opening, the ticket's byte
// length when closing. The ticket begins "s8ch". Its contents (Apple's signed
// notarisation record) are not verified here and install nothing; the stored
// SHA-256 covers them. A ticket carries Apple's signing certificates, so a
// framed tail is never under 1 KiB.
const (
	stapledTrailerMagic   = "t8lr"
	stapledTicketMagic    = "s8ch"
	stapledTrailerBytes   = 16
	minStapledTicketBytes = 1 << 10
	maxStapledTicketBytes = 64 << 10
)

// stapledTicket reports whether the heap bytes from offset to the end are
// exactly one framed stapled ticket. A tail outside the bounds is refused from
// the table of contents alone; otherwise only the two trailers and the
// ticket's four-byte magic are read, never a member or the signature.
func (a archive) stapledTicket(offset uint64) bool {
	if offset >= a.heapSize || a.heapSize-offset < minStapledTicketBytes || a.heapSize-offset > maxStapledTicketBytes {
		return false
	}
	tail := a.heapSize - offset
	read := func(at uint64, n int) ([]byte, bool) {
		out := make([]byte, n)
		_, err := a.source.ReadAt(out, int64(a.heapStart+offset+at)) // #nosec G115 -- bounded by the archive size.
		return out, err == nil
	}
	trailer := func(at uint64, kind uint16, length uint64) bool {
		raw, ok := read(at, stapledTrailerBytes)
		return ok && string(raw[:4]) == stapledTrailerMagic && binary.LittleEndian.Uint16(raw[4:6]) == 1 &&
			binary.LittleEndian.Uint16(raw[6:8]) == kind && binary.LittleEndian.Uint64(raw[8:16]) == length
	}
	ticket := tail - 2*stapledTrailerBytes
	if !trailer(0, 1, 0) || !trailer(tail-stapledTrailerBytes, 2, ticket) {
		return false
	}
	magic, ok := read(stapledTrailerBytes, len(stapledTicketMagic))
	return ok && string(magic) == stapledTicketMagic
}

func parseCertificates(encoded []string) ([]*x509.Certificate, error) {
	if len(encoded) == 0 || len(encoded) > maxCertificates {
		return nil, refuse(ReasonSignature)
	}
	chain := make([]*x509.Certificate, 0, len(encoded))
	for _, text := range encoded {
		compact := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, text)
		if len(compact) > maxCertificateBytes*2 {
			return nil, refuse(ReasonSignature)
		}
		der, err := base64.StdEncoding.DecodeString(compact)
		if err != nil || len(der) > maxCertificateBytes {
			return nil, refuse(ReasonSignature)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(ReasonSignature)
		}
		chain = append(chain, certificate)
	}
	return chain, nil
}

func hasExtension(certificate *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(certificate.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
}

func markHandled(certificate *x509.Certificate) {
	certificate.UnhandledCriticalExtensions = slices.DeleteFunc(slices.Clone(certificate.UnhandledCriticalExtensions), func(oid asn1.ObjectIdentifier) bool {
		return oid.Equal(oidDeveloperIDInstaller) || oid.Equal(oidDeveloperIDIntermediate)
	})
}

// verifyChain checks the chain to the policy roots at time now, the
// Developer ID Installer purpose markers, and the approved team.
func verifyChain(chain []*x509.Certificate, policy TrustPolicy, now time.Time) (string, error) {
	leaf := chain[0]
	if !hasExtension(leaf, oidDeveloperIDInstaller) || leaf.IsCA {
		return "", refuse(ReasonTrust)
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", refuse(ReasonTrust)
	}
	// A leaf that lists extended key usages must list Apple's Developer ID
	// Installer usage. A leaf that lists none is judged by its markers alone.
	if (len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0) &&
		!slices.ContainsFunc(leaf.UnknownExtKeyUsage, func(oid asn1.ObjectIdentifier) bool { return oid.Equal(oidDeveloperIDInstallerEKU) }) {
		return "", refuse(ReasonTrust)
	}
	intermediates := x509.NewCertPool()
	if policy.Intermediates != nil {
		intermediates = policy.Intermediates.Clone()
	}
	for _, certificate := range chain {
		markHandled(certificate)
	}
	for _, certificate := range chain[1:] {
		// Path building verifies with each candidate's key.
		if suppliedkey.Supported(certificate.PublicKey) {
			intermediates.AddCert(certificate)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         policy.Roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return "", refuse(ReasonTrust)
	}
	issuedByDeveloperID := slices.ContainsFunc(chains, func(path []*x509.Certificate) bool {
		return len(path) >= 3 && hasExtension(path[1], oidDeveloperIDIntermediate)
	})
	if !issuedByDeveloperID {
		return "", refuse(ReasonTrust)
	}
	units := leaf.Subject.OrganizationalUnit
	if len(units) != 1 || !teamIdentifierPattern.MatchString(units[0]) {
		return "", refuse(ReasonPublisher)
	}
	if !policy.Teams[units[0]] {
		return "", refuse(ReasonPublisher)
	}
	return units[0], nil
}

type flatFile struct {
	path []string
	kind string
	data *fileData
	ea   []eaExtent
}

func flatten(files []tocFile) ([]flatFile, error) {
	var out []flatFile
	var walk func([]tocFile, []string) error
	walk = func(level []tocFile, parent []string) error {
		if len(parent) >= maxDepth {
			return refuse(ReasonFormat)
		}
		for _, f := range level {
			// Apple's xar writes a member's name element twice; repeats must
			// agree, so a member still has exactly one name.
			if len(f.Name) == 0 || slices.ContainsFunc(f.Name[1:], func(name string) bool { return name != f.Name[0] }) ||
				f.Name[0] == "" || f.Name[0] == "." || f.Name[0] == ".." || strings.ContainsAny(f.Name[0], "/\x00") {
				return refuse(ReasonFormat)
			}
			if len(out) >= maxFiles {
				return refuse(ReasonFormat)
			}
			path := append(slices.Clone(parent), f.Name[0])
			out = append(out, flatFile{path: path, kind: strings.TrimSpace(f.Type), data: f.Data, ea: f.EA})
			if err := walk(f.Files, path); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(files, nil); err != nil {
		return nil, err
	}
	return out, nil
}

// packageInfo returns the parsed document of the archive's one component
// PackageInfo. Two shapes are accepted. A component package has PackageInfo
// at its root and no Distribution. A product archive has a Distribution at its
// root that references exactly one component in the archive, and that
// component directory holds the only PackageInfo. A PackageInfo or
// Distribution anywhere else, at any depth, is refused as ambiguous.
func (a archive) packageInfo(files []flatFile) (pkgInfoDocument, error) {
	var infos, distributions []*flatFile
	for i := range files {
		f := &files[i]
		switch f.path[len(f.path)-1] {
		case "PackageInfo":
			infos = append(infos, f)
		case "Distribution":
			distributions = append(distributions, f)
		}
	}
	if len(infos) != 1 || len(distributions) > 1 || infos[0].kind != "file" || infos[0].data == nil {
		return pkgInfoDocument{}, refuse(ReasonIdentity)
	}
	info := infos[0]
	// A payload belongs to the one component: a folder with a Payload and no
	// PackageInfo would install something no verdict describes.
	infoDir := strings.Join(info.path[:len(info.path)-1], "/")
	for i := range files {
		f := &files[i]
		if f.path[len(f.path)-1] == "Payload" && strings.Join(f.path[:len(f.path)-1], "/") != infoDir {
			return pkgInfoDocument{}, refuse(ReasonIdentity)
		}
	}
	raw, err := a.metadata(info)
	if err != nil {
		return pkgInfoDocument{}, err
	}
	if len(distributions) == 0 {
		if len(info.path) != 1 {
			return pkgInfoDocument{}, refuse(ReasonIdentity)
		}
		return decodePackageInfo(raw)
	}
	distribution := distributions[0]
	if len(distribution.path) != 1 || distribution.kind != "file" || distribution.data == nil ||
		len(info.path) != 2 || !strings.HasSuffix(info.path[0], ".pkg") {
		return pkgInfoDocument{}, refuse(ReasonIdentity)
	}
	document, err := a.metadata(distribution)
	if err != nil {
		return pkgInfoDocument{}, err
	}
	reference, err := componentReference(document)
	if err != nil {
		return pkgInfoDocument{}, err
	}
	if reference.location != "#"+info.path[0] {
		return pkgInfoDocument{}, refuse(ReasonIdentity)
	}
	pkgInfo, err := decodePackageInfo(raw)
	if err != nil {
		return pkgInfoDocument{}, err
	}
	if pkgInfo.Identifier != reference.id {
		return pkgInfoDocument{}, refuse(ReasonIdentity)
	}
	pkgInfo.distributionMinimum = reference.minimum
	return pkgInfo, nil
}

// metadata decodes one small archive member and checks its extracted digest.
func (a archive) metadata(f *flatFile) ([]byte, error) {
	ref, err := parseRef(f.data.Offset, f.data.Length)
	if err != nil {
		return nil, err
	}
	size, ok := parseUint(f.data.Size)
	if !ok || size > maxMetadataBytes || ref.length > maxMetadataBytes {
		return nil, refuse(ReasonIdentity)
	}
	stored, err := a.heap(ref)
	if err != nil {
		return nil, err
	}
	var decoded []byte
	switch f.data.Encoding.Style {
	case "application/octet-stream", "":
		decoded = stored
	case "application/x-gzip":
		if decoded, err = inflate(stored, size, nil); err != nil {
			return nil, err
		}
	case "application/x-bzip2":
		if decoded, err = unbzip2(stored, size); err != nil {
			return nil, err
		}
	default:
		return nil, refuse(ReasonIdentity)
	}
	if uint64(len(decoded)) != size {
		return nil, refuse(ReasonIntegrity)
	}
	id, err := algorithmHash(f.data.Extracted.Style)
	if err != nil {
		return nil, err
	}
	expected, err := hex.DecodeString(strings.TrimSpace(f.data.Extracted.Value))
	if err != nil || subtle.ConstantTimeCompare(digest(id, decoded), expected) != 1 {
		return nil, refuse(ReasonIntegrity)
	}
	return decoded, nil
}

type componentRef struct{ id, location, minimum string }

// pkgRefChildren are the descriptive elements productbuild writes inside a
// pkg-ref: the bundle versions it carries and the apps that must close first.
// None of them references a package, and their text is never a location.
var pkgRefChildren = map[string]bool{"bundle-version": true, "bundle": true, "must-close": true, "app": true}

const maxPkgRefNesting = 3

// componentReference reads a Distribution and returns its one component
// reference. A pkg-ref may only be a child of the root installer-gui-script
// or of a choice there. Every pkg-ref names the same identifier. A choice's
// pkg-ref carries no text; exactly one root pkg-ref carries a location, and it
// is in the archive ("#name"). A remote or second located reference is
// refused.
func componentReference(document []byte) (componentRef, error) {
	if err := scanMetadata(document, "installer-gui-script"); err != nil {
		return componentRef{}, err
	}
	decoder := xml.NewDecoder(bytes.NewReader(document))
	var stack []string
	var found componentRef
	var floor distributionFloor
	ids := map[string]bool{}
	var current *struct {
		id          string
		inRoot      bool
		nested      int
		hasChildren bool
		text        strings.Builder
	}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return componentRef{}, refuse(ReasonIdentity)
		}
		switch t := token.(type) {
		case xml.StartElement:
			floor.observe(stack, t)
			if current != nil {
				// Only productbuild's descriptive children nest inside a
				// pkg-ref, in no namespace; they carry no text, and a
				// pkg-ref that has them carries no location.
				if t.Name.Space != "" || !pkgRefChildren[t.Name.Local] || current.nested >= maxPkgRefNesting {
					return componentRef{}, refuse(ReasonIdentity)
				}
				current.nested++
				current.hasChildren = true
				stack = append(stack, t.Name.Local)
				continue
			}
			if t.Name.Local == "pkg-ref" {
				inRoot := len(stack) == 1
				inChoice := len(stack) == 2 && stack[1] == "choice"
				if !inRoot && !inChoice {
					return componentRef{}, refuse(ReasonIdentity)
				}
				id := ""
				for _, attribute := range t.Attr {
					if attribute.Name.Local == "id" {
						id = attribute.Value
					}
				}
				ids[id] = true
				current = &struct {
					id          string
					inRoot      bool
					nested      int
					hasChildren bool
					text        strings.Builder
				}{id: id, inRoot: inRoot}
			}
			stack = append(stack, t.Name.Local)
		case xml.CharData:
			if len(stack) >= 2 && stack[1] == "volume-check" && len(bytes.TrimSpace(t)) != 0 {
				floor.unknown = true
			}
			if current != nil && current.nested > 0 && len(bytes.TrimSpace(t)) != 0 {
				return componentRef{}, refuse(ReasonIdentity)
			}
			if current != nil && current.nested == 0 {
				current.text.Write(t)
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
			if current != nil && current.nested > 0 {
				current.nested--
				continue
			}
			if current == nil || t.Name.Local != "pkg-ref" {
				continue
			}
			location := strings.TrimSpace(current.text.String())
			if location != "" && current.hasChildren {
				return componentRef{}, refuse(ReasonIdentity)
			}
			if location != "" {
				if !current.inRoot || found.location != "" || !strings.HasPrefix(location, "#") || strings.ContainsAny(location[1:], "/\\:?") {
					return componentRef{}, refuse(ReasonIdentity)
				}
				found = componentRef{id: current.id, location: location}
			}
			current = nil
		}
	}
	if found.location == "" || len(ids) != 1 || !ids[found.id] || !validText(found.id) {
		return componentRef{}, refuse(ReasonIdentity)
	}
	if !floor.unknown {
		found.minimum = floor.minimum
	}
	return found, nil
}

// scanMetadata applies lexical and structural bounds before decoding fields.
func scanMetadata(document []byte, root string) error {
	bounds := newLexer(ReasonIdentity, maxTOCElements/10, maxTOCAttributes/10)
	if _, err := bounds.Write(document); err != nil {
		return err
	}
	if err := bounds.done(); err != nil {
		return err
	}
	return scanDocument(document, root, ReasonIdentity, maxDepth, 0)
}

func decodePackageInfo(raw []byte) (pkgInfoDocument, error) {
	if err := scanMetadata(raw, "pkg-info"); err != nil {
		return pkgInfoDocument{}, err
	}
	var doc pkgInfoDocument
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return pkgInfoDocument{}, refuse(ReasonIdentity)
	}
	return doc, nil
}

type pkgInfoDocument struct {
	distributionMinimum string       // Set only from the matching product archive, never PackageInfo.
	XMLName             xml.Name     `xml:"pkg-info"`
	Identifier          string       `xml:"identifier,attr"`
	Version             string       `xml:"version,attr"`
	InstallLocation     string       `xml:"install-location,attr"`
	PostinstallAction   string       `xml:"postinstall-action,attr"`
	Scripts             []struct{}   `xml:"scripts"`
	Bundles             []bundleInfo `xml:"bundle-version>bundle"`
	// Defined are pkgbuild's top-level bundle elements, which carry each
	// bundle's path and versions; bundle-version then only names them.
	Defined []bundleInfo `xml:"bundle"`
}

type bundleInfo struct {
	ID           string       `xml:"id,attr"`
	Path         string       `xml:"path,attr"`
	ShortVersion string       `xml:"CFBundleShortVersionString,attr"`
	Version      string       `xml:"CFBundleVersion,attr"`
	Nested       []bundleInfo `xml:"bundle"`
}

func bundleDefinitions(doc pkgInfoDocument) []bundleInfo {
	var definitions []bundleInfo
	var walk func([]bundleInfo, int)
	walk = func(level []bundleInfo, depth int) {
		if depth > maxDepth {
			return
		}
		for _, bundle := range level {
			// A bare id is a reference to a bundle defined elsewhere in the
			// document, not a second definition.
			if bundle.Path != "" || bundle.ShortVersion != "" || bundle.Version != "" {
				definitions = append(definitions, bundle)
			}
			walk(bundle.Nested, depth+1)
		}
	}
	walk(doc.Bundles, 0)
	walk(doc.Defined, 0)
	return definitions
}

func packageIdentity(doc pkgInfoDocument, target Target) (Verdict, error) {
	if !validText(doc.Identifier) || !validText(doc.Version) {
		return Verdict{}, refuse(ReasonIdentity)
	}
	var matches []bundleInfo
	for _, bundle := range bundleDefinitions(doc) {
		if bundle.ID == target.BundleIdentifier {
			matches = append(matches, bundle)
		}
	}
	if len(matches) != 1 {
		return Verdict{}, refuse(ReasonTarget)
	}
	version := matches[0].ShortVersion
	if target.VersionField == BundleVersionField {
		version = matches[0].Version
	}
	if !validText(version) {
		return Verdict{}, refuse(ReasonTarget)
	}
	short := matches[0].ShortVersion
	if !validText(short) {
		short = ""
	}
	return Verdict{
		TargetShortVersion:     short,
		InstallerIdentifier:    doc.Identifier,
		InstallerVersion:       doc.Version,
		TargetBundleIdentifier: target.BundleIdentifier,
		TargetVersion:          version,
	}, nil
}

func validText(value string) bool {
	return value != "" && len(value) <= maxTextBytes && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		!strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
