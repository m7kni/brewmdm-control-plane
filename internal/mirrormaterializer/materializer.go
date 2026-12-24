// Package mirrormaterializer runs in customer custody. The control plane receives
// only job claims and digest receipts, never the artifact stream or a file path.
package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

const claimPath = "/api/v1/homebrew-mirror-materialisation-jobs/claim"
const receiptPath = "/api/v1/homebrew-mirror-materialisations"

var errRefused = errors.New("mirror materialisation refused")

// ErrNoJob reports that the control plane answered the claim with its empty
// queue document. It is a normal outcome for a scheduled run, not a refusal.
var ErrNoJob = errors.New("no materialisation job is waiting")

const (
	noClaimableJobCode  = "no-claimable-materialisation-job"
	noClaimableJobCause = "The request conflicts with current state."
)

// Options are local operator policy, not additional wire-protocol limits. Size
// and elapsed time must be explicitly set; there are no permissive defaults.
type Options struct {
	ControlPlane, CredentialFile, UpstreamOrigin string
	MirrorBaseURL, MirrorDirectory, CAFile       string
	MaxArtefactBytes                             int64
	Timeout                                      time.Duration
}

// Run consumes exactly one claim. Publication never replaces an existing name.
// Failed/ambiguous submissions are not retried under an expired or changed lease.
func Run(ctx context.Context, options Options) error {
	control, upstream, mirror, err := validateOptions(options)
	if err != nil || ctx == nil {
		return errRefused
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return errRefused
	}
	maxResponse := int64(limits.ResponseBytes) // #nosec G115 -- limits authority validates below MaxInt64.
	token, err := readCredential(options.CredentialFile)
	if err != nil {
		return errRefused
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if options.CAFile != "" {
		pem, readErr := readBoundedFile(options.CAFile, maxResponse)
		if readErr != nil {
			return errRefused
		}
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil {
			return errRefused
		}
		if !pool.AppendCertsFromPEM(pem) {
			return errRefused
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()
	claimResponse, err := postClaim(ctx, client, control+claimPath, token, maxResponse)
	if errors.Is(err, ErrNoJob) {
		return ErrNoJob
	}
	if err != nil {
		return errRefused
	}
	var wire claimDocument
	if decodeClaim(claimResponse, &wire) != nil {
		return errRefused
	}
	claim := wire.claim()
	if mirrormaterialization.ValidateMaterialisationJobClaim(claim, time.Now()) != nil {
		return errRefused
	}
	upstreamURL, err := parseURL(claim.Job.UpstreamURL)
	if err != nil || origin(upstreamURL) != upstream {
		return errRefused
	}
	mirrorURL, err := parseURL(claim.Job.MirrorURL)
	if err != nil || origin(mirrorURL) != origin(mirror) || !strings.HasPrefix(mirrorURL.Path, mirror.Path) {
		return errRefused
	}
	name := strings.TrimPrefix(mirrorURL.Path, mirror.Path)
	first, _, _ := strings.Cut(name, "/")
	if !safeRelativePath(name) || strings.EqualFold(first, bundleStagingName) ||
		strings.EqualFold(first, importWorkspace) || strings.EqualFold(first, GenerationsDirectory) {
		return errRefused
	}
	deadline := claim.LeaseExpiresAt
	if claim.Job.ValidUntil.Before(deadline) {
		deadline = claim.Job.ValidUntil
	}
	ctx, leaseCancel := context.WithDeadline(ctx, deadline)
	defer leaseCancel()
	root, err := os.OpenRoot(options.MirrorDirectory)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(root)
	if err := materialise(ctx, client, root, name, claim.Job.UpstreamURL, claim.Job.ArtefactSHA256, options.MaxArtefactBytes); err != nil {
		return errRefused
	}
	if err := verifyServed(ctx, client, claim.Job.MirrorURL, claim.Job.ArtefactSHA256, options.MaxArtefactBytes); err != nil {
		return errRefused
	}
	receipt := receiptDocument{
		RecordID: uuid.NewString(), ReceiptID: uuid.NewString(), JobID: claim.Job.ID, JobDigest: claim.Job.Digest,
		LeaseID: claim.LeaseID, LeaseGeneration: claim.LeaseGeneration, PlanID: claim.Job.MaterialisationPlanID,
		PlanDigest: claim.Job.MaterialisationDigest, FormulaName: claim.Job.FormulaName, BottleTag: claim.Job.BottleTag,
		ArtefactSHA256: claim.Job.ArtefactSHA256, MirrorURL: claim.Job.MirrorURL, UpstreamURL: claim.Job.UpstreamURL,
		UpstreamSHA256: claim.Job.ArtefactSHA256, ServedURL: claim.Job.MirrorURL, ServedSHA256: claim.Job.ArtefactSHA256,
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		return errRefused
	}
	_, err = post(ctx, client, control+receiptPath, token, body, http.StatusCreated, maxResponse)
	return err
}

// GenerationsDirectory is reserved for complete offline generations. The
// ordinary object publisher must never write into that namespace.
const GenerationsDirectory = "generations"

const importWorkspace = ".brewmdm-import"

func validateOptions(options Options) (string, string, *url.URL, error) {
	control, err := parseOrigin(options.ControlPlane)
	if err != nil {
		return "", "", nil, errRefused
	}
	upstream, err := parseOrigin(options.UpstreamOrigin)
	if err != nil {
		return "", "", nil, errRefused
	}
	mirror, err := parseMirrorBase(options.MirrorBaseURL)
	if err != nil {
		return "", "", nil, errRefused
	}
	if control == upstream || control == origin(mirror) || upstream == origin(mirror) ||
		!filepath.IsAbs(options.CredentialFile) || !filepath.IsAbs(options.MirrorDirectory) ||
		options.CAFile != "" && !filepath.IsAbs(options.CAFile) ||
		options.MaxArtefactBytes <= 0 || options.MaxArtefactBytes == math.MaxInt64 || options.Timeout <= 0 {
		return "", "", nil, errRefused
	}
	return control, upstream, mirror, nil
}

func parseURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.RawPath != "" || strings.Contains(u.Path, "%") || u.String() != value {
		return nil, errRefused
	}
	return u, nil
}

func parseOrigin(value string) (string, error) {
	u, err := parseURL(value)
	if err != nil || u.Path != "" && u.Path != "/" {
		return "", errRefused
	}
	return origin(u), nil
}

// parseMirrorBase accepts a plain HTTPS directory URL with a trailing slash.
func parseMirrorBase(value string) (*url.URL, error) {
	mirror, err := parseURL(value)
	if err != nil || !strings.HasSuffix(mirror.Path, "/") || !safeRelativePath(strings.TrimSuffix(strings.TrimPrefix(mirror.Path, "/"), "/")) && mirror.Path != "/" {
		return nil, errRefused
	}
	return mirror, nil
}

func origin(u *url.URL) string { return "https://" + u.Host }

func safeRelativePath(value string) bool {
	if value == "" || path.Clean(value) != value || !filepath.IsLocal(value) || strings.ContainsAny(value, "\\\x00\r\n") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if strings.HasPrefix(segment, ".") || segment == "" {
			return false
		}
	}
	return true
}

func readCredential(name string) (string, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0) // #nosec G304 -- explicit operator credential path, never a job-supplied path.
	if err != nil {
		return "", errRefused
	}
	defer closeQuietly(f)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", errRefused
	}
	encodedLength := base64.RawURLEncoding.EncodedLen(mirrormaterialization.MaterialiserTokenBytes)
	raw, err := io.ReadAll(io.LimitReader(f, int64(encodedLength+2)))
	if err != nil {
		return "", errRefused
	}
	value := strings.TrimSuffix(string(raw), "\n")
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != mirrormaterialization.MaterialiserTokenBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return "", errRefused
	}
	return value, nil
}

func readBoundedFile(name string, maximum int64) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- explicit operator CA path.
	if err != nil {
		return nil, errRefused
	}
	defer closeQuietly(f)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, errRefused
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return nil, errRefused
	}
	return data, nil
}

func post(ctx context.Context, client *http.Client, endpoint, token string, body []byte, status int, maximum int64) ([]byte, error) {
	got, _, data, err := send(ctx, client, endpoint, token, body, maximum)
	if err != nil || got != status {
		return nil, errRefused
	}
	return data, nil
}

// postClaim sends the claim. Only the control plane's exact empty-queue
// document, a 409 with a JSON body, becomes ErrNoJob; every other non-200 answer,
// including any other 409, stays an opaque refusal.
func postClaim(ctx context.Context, client *http.Client, endpoint, token string, maximum int64) ([]byte, error) {
	status, header, data, err := send(ctx, client, endpoint, token, []byte("{}"), maximum)
	if err != nil {
		return nil, errRefused
	}
	switch status {
	case http.StatusOK:
		return data, nil
	case http.StatusConflict:
		if emptyQueueDocument(header, data) {
			return nil, ErrNoJob
		}
	}
	return nil, errRefused
}

// emptyQueueDocument matches what the claim route writes for an empty queue:
// the error code plus the failure metadata every error body carries. No other
// key, no trailing data and no other value is accepted.
func emptyQueueDocument(header http.Header, data []byte) bool {
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	var document struct {
		Error     *string `json:"error"`
		Cause     *string `json:"cause"`
		Retryable *bool   `json:"retryable"`
		RequestID *string `json:"requestId"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return document.Error != nil && *document.Error == noClaimableJobCode &&
		document.Cause != nil && *document.Cause == noClaimableJobCause &&
		document.Retryable != nil && !*document.Retryable &&
		document.RequestID != nil && *document.RequestID != ""
}

func send(ctx context.Context, client *http.Client, endpoint, token string, body []byte, maximum int64) (int, http.Header, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, errRefused
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, nil, errRefused
	}
	defer closeQuietly(response.Body)
	if response.ContentLength > maximum || response.Header.Get("Content-Encoding") != "" {
		return 0, nil, nil, errRefused
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return 0, nil, nil, errRefused
	}
	return response.StatusCode, response.Header, data, nil
}

func fetch(ctx context.Context, client *http.Client, endpoint string, maximum int64) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errRefused
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return nil, errRefused
	}
	encoding := response.Header.Get("Content-Encoding")
	if response.StatusCode != http.StatusOK || response.ContentLength > maximum || encoding != "" && encoding != "identity" {
		closeQuietly(response.Body)
		return nil, errRefused
	}
	return response, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func hashCopy(ctx context.Context, target io.Writer, source io.Reader, expected string, maximum int64) error {
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(target, hash), io.LimitReader(contextReader{ctx, source}, maximum+1))
	if err != nil || n > maximum || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errRefused
	}
	return ctx.Err()
}

func materialise(ctx context.Context, client *http.Client, root *os.Root, name, upstream, expected string, maximum int64) (result error) {
	dir, err := root.Open(".")
	if err != nil {
		return errRefused
	}
	defer closeQuietly(dir)
	if !outsideOfflineAncestors(dir) {
		return errRefused
	}
	// The customer server must deny this staging subtree. Mode 0700 separates
	// staging from a web server running as a different user.
	staging, err := ensureOnlineDirectory(dir, bundleStagingName, 0o700)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(staging)
	info, err := staging.Stat()
	if err != nil || info.Mode().Perm() != 0o700 || !outsideOfflineRoot(staging) {
		return errRefused
	}
	temporary := uuid.NewString()
	fd, err := unix.Openat(onlineFD(staging), temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return errRefused
	}
	f := os.NewFile(uintptr(fd), temporary)
	defer func() {
		if err := unix.Unlinkat(onlineFD(staging), temporary, 0); err != nil {
			result = errRefused
		}
	}()
	defer closeQuietly(f)
	response, err := fetch(ctx, client, upstream, maximum)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(response.Body)
	if err := hashCopy(ctx, f, response.Body, expected, maximum); err != nil {
		return errRefused
	}
	if err := f.Sync(); err != nil {
		return errRefused
	}
	if err := f.Chmod(0o444); err != nil {
		return errRefused
	}
	if err := f.Close(); err != nil {
		return errRefused
	}
	if ctx.Err() != nil {
		return errRefused
	}
	parent, leaf, err := onlineDestination(dir, name)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(parent)
	if ctx.Err() != nil || !outsideOfflineAncestors(parent) {
		return errRefused
	}
	if err := unix.Linkat(onlineFD(staging), temporary, onlineFD(parent), leaf, 0); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return errRefused
		}
		// Reclaims may reuse matching immutable customer bytes, never overwrite.
		fd, err := unix.Openat(onlineFD(parent), leaf, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return errRefused
		}
		existing := os.NewFile(uintptr(fd), leaf)
		defer closeQuietly(existing)
		info, err := existing.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return errRefused
		}
		return hashCopy(ctx, io.Discard, existing, expected, maximum)
	}
	return nil
}

func verifyServed(ctx context.Context, client *http.Client, endpoint, expected string, maximum int64) error {
	response, err := fetch(ctx, client, endpoint, maximum)
	if err != nil {
		return errRefused
	}
	defer closeQuietly(response.Body)
	return hashCopy(ctx, io.Discard, response.Body, expected, maximum)
}

func closeQuietly(closer io.Closer) { _ = closer.Close() }
