package pkgcatalogue

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/netguard"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// ErrSourceUnavailable means the vendor URL did not answer with a package:
// a refused address, a transport failure, a redirect off HTTPS or to a URL
// the catalogue cannot record, a status other than 200, or a transfer slower
// than the minimum rate. Nothing was stored, and the refusal is audited.
var ErrSourceUnavailable = errors.New("package catalogue source unavailable")

// ErrImportBusy means the server is already fetching as many vendor URLs as
// it allows at once. Nothing was fetched; try again later.
var ErrImportBusy = errors.New("package catalogue imports busy")

const (
	maxSourceURLBytes = 2048
	maxSourceRedirect = 5
	// sourceFetchBudget bounds one whole fetch, as the upload route bounds
	// an upload's arrival.
	sourceFetchBudget = 75 * time.Minute
	// maxConcurrentImports bounds how many vendor URLs one server fetches at
	// once; a further import is refused with ErrImportBusy.
	maxConcurrentImports = 2
)

// The fetch keeps the upload route's transport floor: after a grace period
// it must average at least sourceMinimumBytesPerSecond, or it is cancelled.
// Tests narrow them while other fetches in the package run, so both are
// atomic and each fetch reads them once when it starts.
var (
	sourceTransferGrace         atomic.Int64 // nanoseconds
	sourceMinimumBytesPerSecond atomic.Int64
)

func init() {
	sourceTransferGrace.Store(int64(30 * time.Second))
	sourceMinimumBytesPerSecond.Store(2 << 20)
}

// Audited refusal reasons for a fetch that delivered no package.
const (
	refusalSourceUnavailable = "source-unavailable"
	refusalSourceAddress     = "source-address"
)

// sourceURLPattern is the revision source column's CHECK in
// db/schema/000000001177_mdm_package_catalogue_revision_sources.sql, word
// for word: a URL is asked for or recorded only if the column could hold it.
const sourceURLPattern = `^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^?#[:space:][:cntrl:]]+$`

var (
	sourceURLExpression = regexp.MustCompile(sourceURLPattern)
	sourceHostPattern   = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
)

type sourcePackageKind uint8

const (
	sourceFlatPackage      sourcePackageKind = iota // Reviewed flat PKG; bounded HTTPS redirects allowed.
	sourcePackageOrZIP                              // Operator-supplied URL.
	sourceExactFlatPackage                          // Feed digest binds bytes at the reviewed URL; no redirects.
)

// ImportRevision fetches the package at sourceURL, an HTTPS vendor URL, and
// admits it exactly as an upload: the same authority, size bound, optional
// declared digest, verification and recording. When the final URL (after at
// most five HTTPS redirects) has no query and names the verified version, the
// revision records it and a Mac is sent there with the verified SHA-256 in its
// manifest; otherwise the revision has no source and waits for hosted
// delivery. A ZIP containing a single regular PKG member uses hosted delivery
// only; declared is the digest of that inner PKG. The revision records the
// ZIP's provenance separately from delivery. Authority precedes fetching.
func (s *Service) ImportRevision(ctx context.Context, session auth.Session, itemID uuid.UUID, sourceURL string, declared *[sha256.Size]byte) (Revision, bool, error) {
	if _, ok := parseSourceURL(sourceURL, false); !ok {
		return Revision{}, false, ErrInvalid
	}
	who, target, now, err := s.beginAdmission(ctx, session, itemID, nil)
	if err != nil {
		return Revision{}, false, err
	}
	if !s.acquireImport() {
		return Revision{}, false, ErrImportBusy
	}
	defer s.releaseImport()
	return s.fetchAndAdmit(ctx, who, itemID, target, now, s.sourceClient(), sourceURL, declared, nil, sourcePackageOrZIP)
}

func (s *Service) sourceClient() *http.Client {
	base := s.source
	if base == nil {
		base = NewSourceClient()
	}
	// The redirect rule holds whichever client fetches.
	client := *base
	client.CheckRedirect = checkSourceRedirect
	return &client
}

func refuseSourceRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (s *Service) fetchAndAdmit(ctx context.Context, who actor, itemID uuid.UUID, target itemTarget, now time.Time, client *http.Client, sourceURL string, declared *[sha256.Size]byte, curated *curatedAdmission, kind sourcePackageKind) (Revision, bool, error) {
	var expectedVersion string
	if curated != nil {
		expectedVersion = curated.check.version
	}
	if kind == sourceExactFlatPackage {
		// A vendor digest binds the flat PKG at the exact reviewed URL, not
		// bytes behind a redirect or a member extracted from a wrapper.
		exact := *client
		exact.CheckRedirect = refuseSourceRedirect
		client = &exact
	}
	fetchCtx, cancel := context.WithTimeout(ctx, sourceFetchBudget)
	defer cancel()
	request, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return Revision{}, false, ErrInvalid
	}
	request.Header.Set("User-Agent", "BrewMDM package catalogue")
	response, err := client.Do(request)
	if err != nil {
		reason := refusalSourceUnavailable
		if errors.Is(err, errNonPublicAddress) {
			reason = refusalSourceAddress
		}
		return Revision{}, false, s.refuseSource(ctx, who, itemID, reason)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Request == nil || response.Request.URL == nil {
		return Revision{}, false, s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
	}
	if _, ok := parseSourceURL(response.Request.URL.String(), true); !ok || (kind == sourceExactFlatPackage && response.Request.URL.String() != sourceURL) {
		return Revision{}, false, s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
	}
	final := ""
	if stable, ok := parseSourceURL(response.Request.URL.String(), false); ok {
		final = stable.String()
	}
	if response.ContentLength > s.maxBytes {
		return Revision{}, false, s.refuse(ctx, who, itemID, "size", nil)
	}
	body := newRateFloor(response.Body, cancel)
	defer body.stop()
	stream := bufio.NewReaderSize(body, len(zipLocalHeader))
	header, _ := stream.Peek(len(zipLocalHeader))
	var revision Revision
	var created bool
	if string(header) == zipLocalHeader {
		if kind != sourcePackageOrZIP {
			return Revision{}, false, s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
		}
		provenance := archiveProvenance{
			downloadOrigin:     "https://" + response.Request.URL.Host,
			requestedURLDigest: sha256.Sum256([]byte(sourceURL)),
		}
		revision, created, err = s.admitZIP(ctx, fetchCtx, who, itemID, target, now, stream, response.ContentLength, declared, expectedVersion, provenance)
		// Quarantine maps a failed copy to ErrInvalid. A broken response is a
		// source refusal, not a bad request or a malformed ZIP received whole.
		if body.readFailed && errors.Is(err, ErrInvalid) {
			return Revision{}, false, s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
		}
	} else {
		revision, created, err = s.admit(ctx, who, itemID, target, now, stream, response.ContentLength, declared, admissionSource{directURL: final, curated: curated}, expectedVersion)
	}
	if err != nil && body.tooSlow() && !errors.As(err, new(RefusedError)) {
		return Revision{}, false, s.refuseSource(ctx, who, itemID, refusalSourceUnavailable)
	}
	return revision, created, err
}

// refuseSource audits a fetch that delivered no package, as a refused upload
// is audited, and reports ErrSourceUnavailable.
func (s *Service) refuseSource(ctx context.Context, who actor, item uuid.UUID, reason string) error {
	if who.scheduled != nil && reason == refusalSourceAddress {
		return RefusedError{Reason: reason}
	}
	if err := s.refuse(ctx, who, item, reason, nil); !errors.As(err, new(RefusedError)) {
		return err
	}
	return ErrSourceUnavailable
}

func (s *Service) acquireImport() bool {
	s.importsOnce.Do(func() { s.imports = make(chan struct{}, maxConcurrentImports) })
	select {
	case s.imports <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Service) releaseImport() { <-s.imports }

// rateFloor cancels the fetch when the bytes read fall behind the minimum
// average rate after the grace period, including while a read is blocked.
type rateFloor struct {
	body       io.Reader
	cancel     context.CancelFunc
	started    time.Time
	grace      time.Duration
	rate       int64
	timer      *time.Timer
	read       int64
	readFailed bool
	slow       atomic.Bool
}

func newRateFloor(body io.Reader, cancel context.CancelFunc) *rateFloor {
	floor := &rateFloor{
		body:    body,
		cancel:  cancel,
		started: time.Now(),
		grace:   time.Duration(sourceTransferGrace.Load()),
		rate:    sourceMinimumBytesPerSecond.Load(),
	}
	floor.timer = time.AfterFunc(floor.grace, floor.expire)
	return floor
}

// due is when the transfer must have read more than read bytes.
func (f *rateFloor) due(read int64) time.Time {
	return f.started.Add(f.grace + time.Duration(read)*time.Second/time.Duration(f.rate))
}

func (f *rateFloor) expire() {
	f.slow.Store(true)
	f.cancel()
}

func (f *rateFloor) Read(p []byte) (int, error) {
	n, err := f.body.Read(p)
	f.read += int64(n)
	switch {
	case err != nil:
		f.readFailed = !errors.Is(err, io.EOF)
		// The transfer is over; verification afterwards is not transfer time.
		f.timer.Stop()
	case n > 0 && !f.slow.Load():
		f.timer.Reset(time.Until(f.due(f.read)))
	}
	return n, err
}

func (f *rateFloor) stop()         { f.timer.Stop() }
func (f *rateFloor) tooSlow() bool { return f.slow.Load() }

// WithSourceClient replaces the client that fetches vendor URLs. Production
// uses NewSourceClient; a test supplies one that trusts its own server.
func (s *Service) WithSourceClient(client *http.Client) {
	s.source = client
}

// parseSourceURL accepts an absolute HTTPS URL with a host name of ASCII
// letters, digits, dots and hyphens (no IP literal in brackets, no
// underscore, no percent-encoding), a path, no user information and no
// fragment: exactly what the source column's CHECK accepts. A query is
// allowed only on a redirect hop, never on a URL that is recorded or asked
// for. The port is free: which addresses may be reached is the dialer's
// decision (refuseNonPublicAddress).
func parseSourceURL(raw string, hop bool) (*url.URL, bool) {
	if raw == "" || len(raw) > maxSourceURLBytes || strings.ContainsAny(raw, " \t\r\n") {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" ||
		parsed.Path == "" || parsed.Path == "/" {
		return nil, false
	}
	if !sourceHostPattern.MatchString(parsed.Host) {
		return nil, false
	}
	if !hop && (parsed.RawQuery != "" || parsed.ForceQuery || parsed.String() != raw || !sourceURLExpression.MatchString(raw)) {
		return nil, false
	}
	return parsed, true
}

// versionedSource reports whether the URL's path names the verified
// installer or app version as a whole version: not inside a longer version.
// A URL that does not ("latest", an unversioned file name) can change under
// a delivery, so it is not recorded.
func versionedSource(source string, verdict flatpkg.Verdict) bool {
	parsed, ok := parseSourceURL(source, false)
	if !ok {
		return false
	}
	for _, version := range []string{verdict.TargetVersion, verdict.InstallerVersion} {
		if containsVersion(parsed.Path, version) {
			return true
		}
	}
	return false
}

func containsVersion(path, version string) bool {
	if version == "" || !strings.ContainsAny(version, "0123456789") {
		return false
	}
	isDigit := func(b byte) bool { return b >= '0' && b <= '9' }
	isWord := func(b byte) bool { return isDigit(b) || (b|0x20 >= 'a' && b|0x20 <= 'z') || b == '.' }
	for start := 0; ; {
		index := strings.Index(path[start:], version)
		if index < 0 {
			return false
		}
		at := start + index
		end := at + len(version)
		before := at == 0 || !isWord(path[at-1])
		continues := end < len(path) && (isDigit(path[end]) || (path[end] == '.' && end+1 < len(path) && isDigit(path[end+1])))
		after := !continues
		if before && after {
			return true
		}
		start = at + 1
	}
}

// NewSourceClient fetches vendor URLs directly (no proxy), over HTTPS only,
// and connects only to public addresses: every dial, including each redirect
// and each address a name resolves to, is checked when it connects.
func NewSourceClient() *http.Client {
	return newSourceClient(nil)
}

// newSourceClient is NewSourceClient with the TLS configuration a test
// supplies to trust its own server; the address check is the same.
func newSourceClient(tlsConfig *tls.Config) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, Control: refuseNonPublicAddress}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Transport: obs.OutboundTransport(transport), CheckRedirect: checkSourceRedirect}
}

func checkSourceRedirect(request *http.Request, via []*http.Request) error {
	if len(via) >= maxSourceRedirect {
		return ErrSourceUnavailable
	}
	if _, ok := parseSourceURL(request.URL.String(), true); !ok {
		return ErrSourceUnavailable
	}
	return nil
}

var errNonPublicAddress = errors.New("package source address is not public")

// refuseNonPublicAddress refuses every address netguard does not judge
// public, the classifier the webhook sender shares, at the moment of
// connection.
func refuseNonPublicAddress(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errNonPublicAddress
	}
	ip := net.ParseIP(host)
	if !publicAddress(ip) {
		return fmt.Errorf("%w: %s", errNonPublicAddress, host)
	}
	return nil
}

func publicAddress(ip net.IP) bool { return netguard.Public(ip) }
