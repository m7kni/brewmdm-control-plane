// Package devauth owns the fail-closed developer authentication credential.
// It does not mint product sessions or infer Owner authority from client data.
package devauth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

var (
	tailnetIPv4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

var (
	ErrRefused            = errors.New("development authentication refused")
	ErrUnavailable        = errors.New("development authentication unavailable")
	ErrProductionConflict = errors.New("development authentication conflicts with production configuration")
)

// Outcome is the complete, bounded vocabulary permitted in dev-auth audit.
type Outcome string

const (
	OutcomeAccepted Outcome = "accepted"
	OutcomeRefused  Outcome = "refused"
)

// UseEvent deliberately carries no request or credential material.
type UseEvent struct {
	Outcome Outcome
}

// Auditor records resolved dev-auth uses selected for audit.
type Auditor interface {
	DevAuthUsed(context.Context, UseEvent) error
}

// Credential keeps presentation material out of ordinary formatting and logs.
type Credential struct {
	presentation []byte
	file         *credentialFileIdentity
}

type credentialFileIdentity struct {
	mu     sync.Mutex
	path   string
	info   os.FileInfo
	active bool
}

// CredentialFileLease serializes authority rotation, publication, and cleanup
// for one secure credential directory. The operating system releases the lock
// when a crashed process closes its descriptors.
type CredentialFileLease struct {
	mu        sync.Mutex
	directory *os.File
	path      string
	active    bool
}

// AcquireCredentialFileLease takes the process-lifetime lock that must be held
// before rotating the development authority or publishing its credential.
func AcquireCredentialFileLease(path string) (*CredentialFileLease, error) {
	if filepath.Clean(path) != path || !filepath.IsAbs(path) || !secureCredentialParent(path) {
		return nil, ErrUnavailable
	}
	parent := filepath.Dir(path)
	initial, err := os.Lstat(parent)
	if err != nil || !initial.IsDir() || initial.Mode().Perm()&0o022 != 0 {
		return nil, ErrUnavailable
	}
	directory, err := os.Open(parent) // #nosec G304 -- canonical configured parent, identity checked after open
	if err != nil {
		return nil, ErrUnavailable
	}
	opened, err := directory.Stat()
	if err != nil || !opened.IsDir() || opened.Mode().Perm()&0o022 != 0 || !os.SameFile(initial, opened) {
		_ = directory.Close()
		return nil, ErrUnavailable
	}
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = directory.Close()
		return nil, ErrUnavailable
	}
	return &CredentialFileLease{directory: directory, path: path, active: true}, nil
}

// WriteCredentialFile publishes while the process-lifetime lease proves that
// any conforming prior publisher is dead.
func (lease *CredentialFileLease) WriteCredentialFile(path string, credential Credential) error {
	if lease == nil {
		return ErrUnavailable
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.active || lease.directory == nil || lease.path != path {
		return ErrUnavailable
	}
	return writeCredentialFile(path, credential, true)
}

// Release relinquishes the process-lifetime credential-directory lock.
func (lease *CredentialFileLease) Release() error {
	if lease == nil {
		return ErrUnavailable
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.active || lease.directory == nil {
		return ErrUnavailable
	}
	unlockErr := syscall.Flock(int(lease.directory.Fd()), syscall.LOCK_UN)
	closeErr := lease.directory.Close()
	lease.directory = nil
	lease.active = false
	if unlockErr != nil || closeErr != nil {
		return ErrUnavailable
	}
	return nil
}

func (Credential) String() string   { return "[REDACTED]" }
func (Credential) GoString() string { return "devauth.Credential([REDACTED])" }
func (Credential) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

func (Credential) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

// Presentation returns an owned copy for the narrow file-delivery boundary.
func (credential Credential) Presentation() []byte {
	return append([]byte(nil), credential.presentation...)
}

// WriteCredentialFile publishes a generated presentation through a
// create-new, owner-only filesystem boundary.
func WriteCredentialFile(path string, credential Credential) error {
	return writeCredentialFile(path, credential, false)
}

func writeCredentialFile(path string, credential Credential, replaceStale bool) error {
	if !validCredentialPathAndMaterial(path, credential) || !secureCredentialParent(path) || credential.file == nil {
		return ErrUnavailable
	}
	credential.file.mu.Lock()
	defer credential.file.mu.Unlock()
	if credential.file.active {
		return ErrUnavailable
	}
	file, err := createCredentialFile(path)
	if replaceStale && errors.Is(err, os.ErrExist) && removeStaleCredentialFile(path) {
		file, err = createCredentialFile(path)
	}
	if err != nil {
		return ErrUnavailable
	}
	created, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return ErrUnavailable
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			removeCredentialPathIfSame(path, created)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return ErrUnavailable
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return ErrUnavailable
	}
	written, writeErr := file.Write(credential.presentation)
	if writeErr != nil || written != len(credential.presentation) {
		return ErrUnavailable
	}
	if err := file.Sync(); err != nil {
		return ErrUnavailable
	}
	if err := file.Close(); err != nil {
		return ErrUnavailable
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || current.Mode().Perm() != 0o600 || !os.SameFile(info, current) {
		return ErrUnavailable
	}
	credential.file.path = path
	credential.file.info = current
	credential.file.active = true
	remove = false
	return nil
}

func createCredentialFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // credential is intentionally owner-only
}

func removeStaleCredentialFile(path string) bool {
	initial, err := os.Lstat(path)
	if err != nil || !staleCredentialMetadataExpected(initial) {
		return false
	}
	file, err := os.Open(path) // #nosec G304 -- canonical configured path, identity checked before removal
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !staleCredentialMetadataExpected(opened) || !os.SameFile(initial, opened) {
		return false
	}
	maximum := int64(credentialPresentationBytes() + 1)
	presentation, err := io.ReadAll(io.LimitReader(file, maximum))
	defer clear(presentation)
	if err != nil || !staleCredentialPresentation(presentation) {
		return false
	}
	current, err := os.Lstat(path)
	if err != nil || !staleCredentialMetadataExpected(current) || !os.SameFile(opened, current) {
		return false
	}
	return os.Remove(path) == nil
}

func staleCredentialMetadataExpected(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1 && int64(stat.Uid) == int64(os.Geteuid()) && info.Mode().IsRegular() && info.Mode() == 0o600
}

func credentialPresentationBytes() int {
	return base64.RawURLEncoding.EncodedLen(int(browserauth.BrowserAuthGeneralSessionTokenBytes))
}

func staleCredentialPresentation(presentation []byte) bool {
	if canonicalCredentialPresentation(presentation) {
		return true
	}
	if len(presentation) >= credentialPresentationBytes() {
		return false
	}
	for _, character := range presentation {
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

func canonicalCredentialPresentation(presentation []byte) bool {
	if len(presentation) != credentialPresentationBytes() {
		return false
	}
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(presentation)))
	defer clear(raw)
	written, err := base64.RawURLEncoding.Decode(raw, presentation)
	if err != nil || written != int(browserauth.BrowserAuthGeneralSessionTokenBytes) {
		return false
	}
	canonical := make([]byte, credentialPresentationBytes())
	defer clear(canonical)
	base64.RawURLEncoding.Encode(canonical, raw[:written])
	return subtle.ConstantTimeCompare(canonical, presentation) == 1
}

func removeCredentialPathIfSame(path string, expected os.FileInfo) {
	current, err := os.Lstat(path)
	if err == nil && current.Mode().IsRegular() && os.SameFile(expected, current) {
		_ = os.Remove(path)
	}
}

// RemoveCredentialFile removes only the exact credential file created for
// this process.
func RemoveCredentialFile(path string, credential Credential) error {
	if !validCredentialPathAndMaterial(path, credential) || !secureCredentialParent(path) || credential.file == nil {
		return ErrUnavailable
	}
	credential.file.mu.Lock()
	defer credential.file.mu.Unlock()
	if !credential.file.active || credential.file.path != path || credential.file.info == nil {
		return ErrUnavailable
	}
	initial, err := os.Lstat(path)
	if err != nil || !initial.Mode().IsRegular() || initial.Mode().Perm() != 0o600 || !os.SameFile(credential.file.info, initial) {
		return ErrUnavailable
	}
	file, err := os.Open(path) // #nosec G304 -- canonical configured path, identity checked before removal
	if err != nil {
		return ErrUnavailable
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0o600 || !os.SameFile(initial, opened) {
		return closeCredentialFileAndRefuse(file)
	}
	content, err := io.ReadAll(io.LimitReader(file, int64(len(credential.presentation)+1)))
	if err != nil || len(content) != len(credential.presentation) || subtle.ConstantTimeCompare(content, credential.presentation) != 1 {
		return closeCredentialFileAndRefuse(file)
	}
	if err := file.Close(); err != nil {
		return ErrUnavailable
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || current.Mode().Perm() != 0o600 || !os.SameFile(opened, current) {
		return ErrUnavailable
	}
	if err := os.Remove(path); err != nil {
		return ErrUnavailable
	}
	credential.file.path = ""
	credential.file.info = nil
	credential.file.active = false
	return nil
}

func closeCredentialFileAndRefuse(file *os.File) error {
	if err := file.Close(); err != nil {
		return ErrUnavailable
	}
	return ErrUnavailable
}

func validCredentialPathAndMaterial(path string, credential Credential) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && len(credential.presentation) == base64.RawURLEncoding.EncodedLen(int(browserauth.BrowserAuthGeneralSessionTokenBytes))
}

func secureCredentialParent(path string) bool {
	parent, err := os.Lstat(filepath.Dir(path))
	return err == nil && parent.IsDir() && parent.Mode().Perm()&0o022 == 0
}

// Thirty refusals per minute is ample for mistyped or stale credentials while
// bounding audit writes to 30 per window per process.
const (
	refusalAuditWindow     = time.Minute
	refusalAuditsPerWindow = 30
)

// Authenticator verifies a process-local generated credential.
type Authenticator struct {
	enabled            bool
	presentation       []byte
	auditor            Auditor
	refusalMu          sync.Mutex
	refusalWindowStart time.Time
	refusalCount       int
	now                func() time.Time
}

// PermittedOrigin reports whether a canonical request origin is local or
// belongs to a tailnet namespace.
func PermittedOrigin(value string) bool {
	hostname, ok := canonicalOriginHostname(value)
	if !ok {
		return false
	}
	if hostname == "localhost" {
		return true
	}
	if address, err := netip.ParseAddr(hostname); err == nil {
		return address.IsLoopback() || tailnetIPv4.Contains(address) || tailnetIPv6.Contains(address)
	}
	return exactTailnetHostname(hostname)
}

func exactTailnetHostname(hostname string) bool {
	if hostname == "ts.net" || !strings.HasSuffix(hostname, ".ts.net") {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func canonicalOriginHostname(value string) (string, bool) {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
		return "", false
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	hostname := parsed.Hostname()
	if hostname == "" || parsed.Host != strings.ToLower(parsed.Host) || hostname != strings.ToLower(hostname) || strings.HasSuffix(hostname, ".") || parsed.String() != value {
		return "", false
	}
	port := parsed.Port()
	if parsed.Scheme == "http" && port == "80" || parsed.Scheme == "https" && port == "443" {
		return "", false
	}
	return hostname, true
}

// New constructs the runtime verifier. Production indicators are values whose
// presence makes enabled developer authentication a startup conflict.
func New(enabled bool, productionIndicators []string, random io.Reader, auditor Auditor) (*Authenticator, Credential, error) {
	if !enabled {
		return &Authenticator{}, Credential{}, nil
	}
	if len(productionIndicators) != 0 {
		return nil, Credential{}, ErrProductionConflict
	}
	if random == nil || auditor == nil {
		return nil, Credential{}, ErrUnavailable
	}
	raw := make([]byte, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	defer clear(raw)
	if _, err := io.ReadFull(random, raw); err != nil {
		return nil, Credential{}, ErrUnavailable
	}
	presentation := []byte(base64.RawURLEncoding.EncodeToString(raw))
	return &Authenticator{enabled: true, presentation: append([]byte(nil), presentation...), auditor: auditor, now: time.Now}, Credential{presentation: presentation, file: &credentialFileIdentity{}}, nil
}

// Authenticate resolves origin before comparing credential material. Accepted
// uses are audited; refusal audits are bounded per process and time window.
func (authenticator *Authenticator) Authenticate(ctx context.Context, origin string, presented []byte) error {
	if authenticator == nil || !authenticator.enabled || authenticator.auditor == nil {
		recordFailure(ctx, obs.CauseDevAuthDisabled)
		return ErrRefused
	}
	accepted := PermittedOrigin(origin) && subtle.ConstantTimeCompare(authenticator.presentation, presented) == 1
	outcome := OutcomeRefused
	if accepted {
		outcome = OutcomeAccepted
	}
	if !accepted && !authenticator.allowRefusalAudit() {
		recordFailure(ctx, refusalCause(PermittedOrigin(origin)))
		return ErrRefused
	}
	if err := authenticator.auditor.DevAuthUsed(ctx, UseEvent{Outcome: outcome}); err != nil {
		recordFailure(ctx, obs.CauseDevAuthAuditFailed)
		return ErrUnavailable
	}
	if !accepted {
		// The public refusal stays identical either way. Which check refused is
		// resolved only here, for the server log, and PermittedOrigin is
		// re-evaluated rather than hoisted so the accepted-path expression above
		// keeps its exact short-circuit shape.
		recordFailure(ctx, refusalCause(PermittedOrigin(origin)))
		return ErrRefused
	}
	return nil
}

func (authenticator *Authenticator) allowRefusalAudit() bool {
	authenticator.refusalMu.Lock()
	defer authenticator.refusalMu.Unlock()
	now := authenticator.now()
	if authenticator.refusalCount == 0 || !now.Before(authenticator.refusalWindowStart.Add(refusalAuditWindow)) {
		authenticator.refusalWindowStart = now
		authenticator.refusalCount = 0
	}
	if authenticator.refusalCount >= refusalAuditsPerWindow {
		return false
	}
	authenticator.refusalCount++
	return true
}

func refusalCause(originPermitted bool) obs.AuthenticationCause {
	if !originPermitted {
		return obs.CauseDevAuthOriginRefused
	}
	return obs.CauseDevAuthCredentialMismatch
}

// recordFailure names the branch that refused a development-authentication
// verify. It carries no origin, credential, or presented material.
func recordFailure(ctx context.Context, cause obs.AuthenticationCause) {
	obs.RecordAuthenticationFailure(ctx, obs.AuthenticationFailure{
		Subsystem: obs.AuthenticationSubsystemDevAuth,
		Route:     obs.RouteDevelopmentSession,
		Cause:     cause,
	})
}
