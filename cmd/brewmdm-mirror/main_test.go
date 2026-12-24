package main_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

// The executable crosses three actual TLS connections. Only the control-plane
// storage boundary is a fixture; no materialisation function is substituted.
func TestMirrorCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "brewmdm-mirror")
	// The build is bounded by the test binary's own deadline (go test -timeout),
	// not a fixed minute: a cold build cache on a busy 4-CPU host takes longer.
	// It may use half of what is left, so the scenarios below still have time and
	// a slow build fails here with its output instead of as a whole-binary panic.
	buildContext, cancelBuild := t.Context(), func() {}
	if deadline, ok := t.Deadline(); ok {
		buildContext, cancelBuild = context.WithDeadline(t.Context(), time.Now().Add(time.Until(deadline)/2))
	}
	defer cancelBuild()
	build := exec.CommandContext(buildContext, "go", "build", "-o", binary, ".") // #nosec G204 -- fixed Go build of this package into a test-owned temporary directory.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("customer materialiser executable is absent: %v: %s", err, output)
	}
	for _, scenario := range []string{"verified", "upstream-checksum", "served-checksum", "oversize", "oversize-chunked", "redirect", "upstream-origin", "mirror-origin", "traversal", "symlink", "existing-conflict", "bad-token", "untrusted-tls", "expired-lease", "deadline", "receipt-refused", "duplicate-claim-field", "empty-queue", "claim-conflict"} {
		t.Run(scenario, func(t *testing.T) { runCLI(t, binary, scenario) })
	}
}

func runCLI(t *testing.T, binary, scenario string) {
	t.Helper()
	watchdog := time.Minute
	if scenario == "deadline" {
		watchdog = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	dir := t.TempDir()
	root := filepath.Join(dir, "customer-mirror")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	bottle := []byte("fixture bottle bytes kept only by the customer materialiser and customer mirror\n")
	if scenario == "oversize" || scenario == "oversize-chunked" {
		// The admitted checksum matches the oversized stream: a checksum check
		// cannot accidentally substitute for the byte-budget refusal.
		bottle = bytes.Repeat(bottle, 2)
	}
	digest := sha256.Sum256(bottle)
	sha := hex.EncodeToString(digest[:])
	objectPath := "/bottles/sha256:" + sha
	var mu sync.Mutex
	var upstreamRequests, mirrorRequests, receiptAttempts, receipts int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamRequests++
		mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			t.Error("control-plane credential leaked upstream")
		}
		if scenario == "redirect" {
			http.Redirect(w, r, "/must-not-follow", http.StatusTemporaryRedirect)
			return
		}
		if scenario == "deadline" {
			<-r.Context().Done()
			return
		}
		if scenario == "upstream-checksum" {
			_, _ = w.Write([]byte("corrupt"))
			return
		}
		if scenario == "oversize-chunked" {
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write(bottle)
	}))
	defer upstream.Close()
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mirrorRequests++
		mu.Unlock()
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Error("mirror must receive only credential-free GETs")
		}
		if scenario == "served-checksum" {
			_, _ = w.Write([]byte("corrupt served object"))
			return
		}
		http.FileServer(http.Dir(root)).ServeHTTP(w, r)
	}))
	defer mirror.Close()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x51}, mirrormaterialization.MaterialiserTokenBytes))
	d43 := base64.RawURLEncoding.EncodeToString(digest[:])
	job := mirrormaterialization.MaterialisationJobClaim{
		Job: mirrormaterialization.MaterialisationJob{ID: uuid.NewString(), Digest: d43,
			MaterialisationJobInput: mirrormaterialization.MaterialisationJobInput{AssignmentID: uuid.NewString(), AssignmentRevision: 1, AssignmentDigest: d43,
				MaterialisationPlanID: uuid.NewString(), MaterialisationDigest: d43, FormulaName: "homebrew/core/fixture", BottleTag: "arm64_sonoma", UpstreamURL: upstream.URL + "/bottle", ArtefactSHA256: sha, MirrorURL: mirror.URL + objectPath},
			ValidUntil: time.Now().Add(time.Hour)},
		LeaseID: uuid.NewString(), LeaseGeneration: 1, LeaseExpiresAt: time.Now().Add(time.Minute),
	}
	if scenario == "upstream-origin" {
		job.Job.UpstreamURL = mirror.URL + "/unexpected"
	}
	if scenario == "mirror-origin" {
		job.Job.MirrorURL = upstream.URL + objectPath
	}
	if scenario == "traversal" {
		job.Job.MirrorURL = mirror.URL + "/%2e%2e/outside"
	}
	if scenario == "expired-lease" {
		job.LeaseExpiresAt = time.Now().Add(-time.Minute)
	}
	if scenario == "symlink" {
		outside := filepath.Join(dir, "outside")
		if err := os.Mkdir(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "bottles")); err != nil {
			t.Fatal(err)
		}
	}
	if scenario == "existing-conflict" {
		if err := os.Mkdir(filepath.Join(root, "bottles"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, objectPath), []byte("existing customer object"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixture := &coordinatorFixture{claim: job, token: token, claimErr: map[string]error{
		"empty-queue":    mirrormaterialization.ErrRefused,
		"claim-conflict": mirrormaterialization.ErrConflict,
	}[scenario], onRecord: func(receipt mirrormaterialization.MaterialisationReceipt) error {
		mu.Lock()
		defer mu.Unlock()
		receiptAttempts++
		if upstreamRequests != 1 || mirrorRequests != 1 {
			t.Error("receipt submitted without both real byte transfers")
		}
		if receipt.MaterialisationJobID != job.Job.ID || receipt.MaterialisationJobDigest != job.Job.Digest || receipt.ClaimLeaseID != job.LeaseID || receipt.ClaimLeaseGeneration != job.LeaseGeneration ||
			receipt.MaterialisationPlanID != job.Job.MaterialisationPlanID || receipt.MaterialisationDigest != job.Job.MaterialisationDigest || receipt.FormulaName != job.Job.FormulaName ||
			receipt.BottleTag != job.Job.BottleTag || receipt.ArtefactSHA256 != sha || receipt.MirrorURL != job.Job.MirrorURL || receipt.UpstreamURL != job.Job.UpstreamURL ||
			receipt.UpstreamArtefactSHA256 != sha || receipt.ServedArtefactSHA256 != sha || receipt.ServedURL != job.Job.MirrorURL {
			t.Error("receipt lost admitted tuple or actual verified hashes")
		}
		if scenario == "receipt-refused" {
			return mirrormaterialization.ErrUnauthorized
		}
		receipts++
		return nil
	}}
	router := chi.NewRouter()
	if err := httpapi.MountMirrorMaterializationRoutes(router, httpapi.MirrorMaterializationRoutesConfig{Sessions: fixture, Authority: fixture, Service: fixture, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if bytes.Contains(raw, bottle) || (r.URL.Path != "/api/v1/homebrew-mirror-materialisation-jobs/claim" && r.URL.Path != "/api/v1/homebrew-mirror-materialisations") {
			t.Error("BrewMDM received bottle data or an unexpected route")
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if scenario == "duplicate-claim-field" {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, r)
			response := bytes.TrimSpace(recorder.Body.Bytes())
			response = append(response[:len(response)-1], []byte(`,"materialisationJobId":"`+job.Job.ID+`"}`)...)
			_, _ = w.Write(response)
			return
		}
		router.ServeHTTP(w, r)
	}))
	defer control.Close()
	caFile := filepath.Join(dir, "fixture-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	credentialFile := filepath.Join(dir, "synthetic-credential")
	credential := token
	if scenario == "bad-token" {
		credential = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x52}, mirrormaterialization.MaterialiserTokenBytes))
	}
	if err := os.WriteFile(credentialFile, []byte(credential+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--control-plane", control.URL, "--credential-file", credentialFile, "--upstream-origin", upstream.URL, "--mirror-base-url", mirror.URL + "/", "--mirror-directory", root, "--max-artefact-bytes", "128", "--timeout", "10s"}
	if scenario == "oversize" || scenario == "oversize-chunked" {
		args = append(args, "--max-artefact-bytes", "80")
	}
	if scenario == "deadline" {
		args = append(args, "--timeout", "150ms")
	}
	if scenario != "untrusted-tls" {
		args = append(args, "--ca-file", caFile)
	}
	command := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- executable just built from this package; fixture-only arguments and token path.
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("outer process watchdog expired; tool did not enforce its own deadline: %v", ctx.Err())
	}
	mu.Lock()
	defer mu.Unlock()
	switch scenario {
	case "empty-queue":
		// An empty queue is success for a scheduled worker, with its own line and no I/O beyond the claim.
		if err != nil || string(output) != "no materialisation job is waiting\n" {
			t.Fatalf("empty queue was not a distinct success: %v %q", err, output)
		}
		if upstreamRequests != 0 || mirrorRequests != 0 || receiptAttempts != 0 || receipts != 0 {
			t.Fatalf("empty queue performed work: upstream=%d mirror=%d receipts=%d/%d", upstreamRequests, mirrorRequests, receiptAttempts, receipts)
		}
	case "verified":
		if err != nil || receipts != 1 {
			t.Fatalf("real tool failed: %v %s; receipts=%d", err, output, receipts)
		}
		content, readErr := os.ReadFile(filepath.Join(root, objectPath)) // #nosec G304 -- fixture-generated digest path under test-owned directory.
		if readErr != nil || !bytes.Equal(content, bottle) {
			t.Fatalf("customer bytes not materialised: %q %v", content, readErr)
		}
		if !bytes.Contains(output, []byte("materialisation verified")) {
			t.Fatalf("missing success outcome: %s", output)
		}
	default:
		if err == nil || receipts != 0 {
			t.Fatalf("hostile scenario accepted: err=%v receipts=%d output=%s", err, receipts, output)
		}
		if scenario == "upstream-origin" || scenario == "mirror-origin" || scenario == "traversal" || scenario == "expired-lease" || scenario == "bad-token" || scenario == "duplicate-claim-field" || scenario == "untrusted-tls" || scenario == "claim-conflict" {
			if upstreamRequests != 0 || mirrorRequests != 0 {
				t.Fatalf("refused claim performed data-plane I/O: %d/%d", upstreamRequests, mirrorRequests)
			}
		}
		if scenario == "claim-conflict" && string(output) != "mirror materialisation refused; check configuration, credential, lease, and customer origins\n" {
			t.Fatalf("a non-empty-queue 409 lost the opaque refusal: %q", output)
		}
		if scenario == "redirect" && upstreamRequests != 1 {
			t.Fatalf("redirect followed: %d requests", upstreamRequests)
		}
		if scenario == "deadline" && upstreamRequests != 1 {
			t.Fatal("deadline proof never reached the blocking upstream transfer")
		}
		if scenario == "upstream-checksum" || scenario == "oversize" || scenario == "oversize-chunked" || scenario == "redirect" || scenario == "deadline" {
			if _, err := os.Lstat(filepath.Join(root, objectPath)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unverified object was published: %v", err)
			}
			if mirrorRequests != 0 {
				t.Fatal("served verification attempted before upstream proof")
			}
		}
		if scenario == "existing-conflict" {
			content, readErr := os.ReadFile(filepath.Join(root, objectPath)) // #nosec G304 -- fixture-generated digest path under test-owned directory.
			if readErr != nil || string(content) != "existing customer object" {
				t.Fatal("existing customer object overwritten")
			}
		}
		if scenario == "receipt-refused" {
			if receiptAttempts != 1 {
				t.Fatal("receipt refusal proof did not reach the actual authenticated POST")
			}
		}
		if scenario == "served-checksum" || scenario == "receipt-refused" {
			content, readErr := os.ReadFile(filepath.Join(root, objectPath)) // #nosec G304 -- fixture-generated digest path under test-owned directory.
			if readErr != nil || !bytes.Equal(content, bottle) {
				t.Fatal("verified customer object missing after later refusal")
			}
		}
	}
	staging, err := os.ReadDir(filepath.Join(root, ".brewmdm-staging"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if len(staging) != 0 {
		t.Fatal("partial staging file retained")
	}
	if bytes.Contains(output, []byte(token)) || bytes.Contains(output, []byte(credential)) || strings.Contains(string(output), "unexpected") {
		t.Fatal("untrusted or credential content leaked in diagnostics")
	}
}

type coordinatorFixture struct {
	claim    mirrormaterialization.MaterialisationJobClaim
	token    string
	claimErr error
	onRecord func(mirrormaterialization.MaterialisationReceipt) error
}

func (f *coordinatorFixture) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, errors.New("unused owner surface")
}
func (f *coordinatorFixture) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "", errors.New("unused agent surface")
}
func (f *coordinatorFixture) IssueMaterialiserCredential(context.Context, auth.Session) (mirrormaterialization.MaterialiserCredential, error) {
	return mirrormaterialization.MaterialiserCredential{}, errors.New("unused owner surface")
}
func (f *coordinatorFixture) RevokeMaterialiserCredential(context.Context, auth.Session, string) error {
	return errors.New("unused owner surface")
}
func (f *coordinatorFixture) CreateMaterialisationJob(context.Context, auth.Session, mirrormaterialization.MaterialisationJobInput) (mirrormaterialization.MaterialisationJob, error) {
	return mirrormaterialization.MaterialisationJob{}, errors.New("unused owner surface")
}
func (f *coordinatorFixture) AdmitArtifactOperation(context.Context, []byte, mirrormaterialization.AdmissionRequest) error {
	return errors.New("unused agent surface")
}
func (*coordinatorFixture) GrantArtifactOperation(context.Context, []byte, mirrormaterialization.AdmissionRequest) ([]byte, error) {
	return nil, errors.New("unused agent surface")
}
func (f *coordinatorFixture) OfferArtifactOperation(context.Context, []byte, mirrormaterialization.OfferRequest) (mirrormaterialization.AdmissionRequest, string, error) {
	return mirrormaterialization.AdmissionRequest{}, "", nil
}
func (*coordinatorFixture) ReadMirrorPins(context.Context, []byte, string) (mirrormaterialization.MirrorPins, error) {
	return mirrormaterialization.MirrorPins{}, errors.New("unexpected pin read")
}
func (f *coordinatorFixture) ClaimMaterialisationJob(_ context.Context, token []byte) (mirrormaterialization.MaterialisationJobClaim, error) {
	if base64.RawURLEncoding.EncodeToString(token) != f.token {
		return mirrormaterialization.MaterialisationJobClaim{}, mirrormaterialization.ErrUnauthorized
	}
	if f.claimErr != nil {
		return mirrormaterialization.MaterialisationJobClaim{}, f.claimErr
	}
	return f.claim, nil
}
func (f *coordinatorFixture) RecordMaterialisation(_ context.Context, token []byte, receipt mirrormaterialization.MaterialisationReceipt) error {
	if base64.RawURLEncoding.EncodeToString(token) != f.token {
		return mirrormaterialization.ErrUnauthorized
	}
	return f.onRecord(receipt)
}
