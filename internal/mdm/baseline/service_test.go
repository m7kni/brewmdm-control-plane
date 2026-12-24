package baseline

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// testCustody is a real AES-GCM custody that binds the record id as AAD, so a
// ciphertext moved to another record fails to open, as the production custody does.
type testCustody struct {
	key       []byte
	sealErr   error
	openErr   error
	sealCalls atomic.Int64
}

func newTestCustody() *testCustody { return &testCustody{key: bytes.Repeat([]byte{0x5c}, 32)} }

func (c *testCustody) gcm() cipher.AEAD {
	block, _ := aes.NewCipher(c.key)
	gcm, _ := cipher.NewGCM(block)
	return gcm
}

func (c *testCustody) SealMDMBaselineBinding(_ context.Context, recordID string, plaintext []byte) (brewcrypto.SealedMDMBaselineBinding, error) {
	c.sealCalls.Add(1)
	if c.sealErr != nil {
		return brewcrypto.SealedMDMBaselineBinding{}, c.sealErr
	}
	gcm := c.gcm()
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm.Seal(nil, nonce, plaintext, []byte(recordID))
	boundary := len(sealed) - gcm.Overhead()
	return brewcrypto.SealedMDMBaselineBinding{DEKGeneration: 1, AADVersion: 1, Nonce: nonce, Ciphertext: sealed[:boundary], Tag: sealed[boundary:]}, nil
}

func (c *testCustody) OpenMDMBaselineBinding(_ context.Context, recordID string, sealed brewcrypto.SealedMDMBaselineBinding) ([]byte, error) {
	if c.openErr != nil {
		return nil, c.openErr
	}
	combined := append(append([]byte{}, sealed.Ciphertext...), sealed.Tag...)
	plaintext, err := c.gcm().Open(nil, sealed.Nonce, combined, []byte(recordID))
	if err != nil {
		return nil, errors.New("authentication failed " + recordID)
	}
	return plaintext, nil
}

// memoryRepository is an in-memory Repository that records every audit event
// it would write and refuses when denied is set, as the capability check does.
type memoryRepository struct {
	denied  bool
	stored  []StoredBinding
	audited []AuditEvent
	failure error
}

func (r *memoryRepository) allow() error {
	if r.denied {
		return ErrForbidden
	}
	return r.failure
}

func (r *memoryRepository) SaveBinding(_ context.Context, _ auth.Session, build func(int64, uuid.UUID) (SealedBinding, int, int, error)) (BindingSummary, error) {
	if err := r.allow(); err != nil {
		return BindingSummary{}, err
	}
	revision, id := int64(len(r.stored)+1), uuid.New()
	sealed, values, grants, err := build(revision, id)
	if err != nil {
		return BindingSummary{}, err
	}
	summary := BindingSummary{Revision: revision, Values: values, Grants: grants, CreatedAt: time.Unix(1_700_000_000, 0).UTC()}
	r.stored = append(r.stored, StoredBinding{ID: id.String(), Summary: summary, Sealed: sealed})
	r.audited = append(r.audited, AuditEvent{Name: AuditBindingSaved, BindingRevision: revision})
	return summary, nil
}

func (r *memoryRepository) ReadBinding(_ context.Context, _ auth.Session, revision int64) (StoredBinding, error) {
	if err := r.allow(); err != nil {
		return StoredBinding{}, err
	}
	if revision < 1 || int(revision) > len(r.stored) {
		return StoredBinding{}, ErrBindingNotFound
	}
	r.audited = append(r.audited, AuditEvent{Name: AuditBindingRead, BindingRevision: revision})
	return r.stored[revision-1], nil
}

func (r *memoryRepository) ListBindings(_ context.Context, _ auth.Session, after int64, limit int) ([]BindingSummary, error) {
	if err := r.allow(); err != nil {
		return nil, err
	}
	var out []BindingSummary
	for _, stored := range r.stored {
		if stored.Summary.Revision > after && len(out) < limit {
			out = append(out, stored.Summary)
		}
	}
	return out, nil
}

func (r *memoryRepository) Serve(_ context.Context, _ auth.Session, event func(int) AuditEvent, produce func() ([]byte, error)) ([]byte, error) {
	if err := r.allow(); err != nil {
		return nil, err
	}
	body, err := produce()
	if err != nil {
		return nil, err
	}
	r.audited = append(r.audited, event(len(body)))
	return body, nil
}

// twoRevisions is a catalogue with the real published revision and one
// derived successor, so a diff between two immutable revisions is possible.
type twoRevisions struct{ manifests map[string]Manifest }

func newTwoRevisions(t *testing.T) twoRevisions {
	t.Helper()
	from := current(t)
	to := from
	to.Revision = "2026.11.1"
	to.Rows = nil
	for _, row := range from.Rows {
		if row.Key == "server/content-caching" {
			continue
		}
		if row.Key == "server/screen-lock" {
			row.Keys = []KeyIntent{literalInt("idleTime", 7313)}
		}
		to.Rows = append(to.Rows, row)
	}
	return twoRevisions{manifests: map[string]Manifest{from.Revision: from, to.Revision: to}}
}

func (c twoRevisions) Revisions() ([]PublishedRevision, error) {
	var out []PublishedRevision
	for _, revision := range []string{currentRevision, "2026.11.1"} {
		digest, err := c.manifests[revision].Digest()
		if err != nil {
			return nil, err
		}
		out = append(out, PublishedRevision{Revision: revision, Digest: digest})
	}
	return out, nil
}

func (c twoRevisions) Manifest(revision string) (Manifest, error) {
	if !revisionPattern.MatchString(revision) {
		return Manifest{}, ErrInvalidRequest
	}
	if manifest, ok := c.manifests[revision]; ok {
		return manifest, nil
	}
	return Manifest{}, ErrRevisionNotFound
}

var ownerSession = auth.Session{ID: "00000000-0000-4000-8000-000000000001", UserID: "00000000-0000-4000-8000-000000000002", Scope: auth.GeneralSession}

// testLimits is the real Owner API limits source, as production wires it.
func testLimits(t *testing.T) adminapi.Limits {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func newTestService(t *testing.T) (*Service, *memoryRepository, *testCustody) {
	t.Helper()
	repository, custody := &memoryRepository{}, newTestCustody()
	service, err := NewService(repository, custody, newTwoRevisions(t), testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	return service, repository, custody
}

func canaryBinding(t *testing.T) Binding {
	t.Helper()
	b := bindingFor(current(t), TemplateLaptop, 0, canaryValue)
	for i := range b.PPPC {
		b.PPPC[i].Identity = CodeIdentity{Identifier: "com.canary.leak-app", IdentifierType: "bundleID", CodeRequirement: canaryRequirement}
	}
	return b
}

func TestBindingRoundTripKeepsValuesOutOfEveryProjection(t *testing.T) {
	service, repository, _ := newTestService(t)
	ctx := context.Background()
	original := canaryBinding(t)
	summary, err := service.SaveBinding(ctx, ownerSession, original)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Revision != 1 || summary.Values != len(original.Values) || summary.Grants != len(original.PPPC) {
		t.Fatalf("summary = %+v", summary)
	}
	second, err := service.SaveBinding(ctx, ownerSession, original)
	if err != nil || second.Revision != 2 {
		t.Fatalf("second save = %+v, %v", second, err)
	}

	loaded, err := service.LoadBinding(ctx, ownerSession, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Revision != 1 {
		t.Fatalf("loaded revision = %d", loaded.Revision)
	}
	want, got := original, loaded
	want.Revision = 1
	wantDigest, _ := normalizeBinding(want).digest()
	gotDigest, _ := got.digest()
	if wantDigest != gotDigest {
		t.Fatal("loaded binding does not digest like the saved one")
	}
	// The same binding evaluates identically before and after the round trip.
	m := current(t)
	in := validInputs(TemplateLaptop, 1)
	before, errBefore := Evaluate(m, normalizeBinding(want), in)
	after, errAfter := Evaluate(m, loaded, in)
	if errBefore != nil || errAfter != nil {
		t.Fatalf("evaluate: %v / %v", errBefore, errAfter)
	}
	tokenBefore, _ := before.PreviewToken()
	tokenAfter, _ := after.PreviewToken()
	if before.Publishable() != after.Publishable() || tokenBefore != tokenAfter {
		t.Fatal("round trip changed the evaluation")
	}

	// Nothing that leaves the service or reaches storage is plaintext.
	for _, stored := range repository.stored {
		assertNoCanary(t, "sealed ciphertext", string(stored.Sealed.Ciphertext)+string(stored.Sealed.Nonce)+string(stored.Sealed.Tag)+stored.ID)
	}
	page, err := service.ListBindings(ctx, ownerSession, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	assertNoCanary(t, "binding page", string(encoded))
	assertNoCanary(t, "audit ledger", fmt.Sprintf("%+v", repository.audited))
	for _, event := range repository.audited {
		if event.ManifestRevision != "" || event.Template != "" {
			t.Fatalf("binding audit event carries export fields: %+v", event)
		}
	}
}

func TestBindingTamperingIsDetected(t *testing.T) {
	service, repository, _ := newTestService(t)
	ctx := context.Background()
	if _, err := service.SaveBinding(ctx, ownerSession, canaryBinding(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SaveBinding(ctx, ownerSession, Binding{Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "another"}}}); err != nil {
		t.Fatal(err)
	}
	// Ciphertext moved to another record id fails authentication.
	moved := repository.stored[0]
	moved.ID = repository.stored[1].ID
	repository.stored[0] = moved
	if _, err := service.LoadBinding(ctx, ownerSession, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("moved ciphertext error = %v, want ErrUnavailable", err)
	}
	// A revision column swapped between two genuine rows is caught by the
	// authenticated revision inside the plaintext.
	repository.stored[0], repository.stored[1] = repository.stored[1], repository.stored[0]
	repository.stored[0].Summary.Revision, repository.stored[1].Summary.Revision = 1, 2
	if _, err := service.LoadBinding(ctx, ownerSession, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("swapped revision error = %v, want ErrUnavailable", err)
	}
	if _, err := service.LoadBinding(ctx, ownerSession, 99); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("missing revision error = %v", err)
	}
	if _, err := service.LoadBinding(ctx, ownerSession, 0); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("zero revision error = %v", err)
	}
}

func TestBindingDocumentDecodeIsStrict(t *testing.T) {
	good, err := encodeBindingDocument(3, Binding{Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeBindingDocument(good, 3); err != nil {
		t.Fatalf("good document refused: %v", err)
	}
	for name, raw := range map[string][]byte{
		"wrong revision": good,
		"trailing json":  append(append([]byte{}, good...), []byte(`{}`)...),
		"unknown field":  []byte(strings.Replace(string(good), `"values"`, `"extra":1,"values"`, 1)),
		"wrong format":   []byte(strings.Replace(string(good), BindingFormat, "other", 1)),
		"not json":       []byte("nope"),
	} {
		revision := int64(3)
		if name == "wrong revision" {
			revision = 4
		}
		if _, err := decodeBindingDocument(raw, revision); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: error = %v, want ErrUnavailable", name, err)
		}
	}
}

func TestValidateBindingBoundsAndShape(t *testing.T) {
	ok := Binding{Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "v"}}}
	if err := ValidateBinding(ok); err != nil {
		t.Fatal(err)
	}
	tooManyValues := Binding{}
	for i := range MaxBindingValues + 1 {
		tooManyValues.Values = append(tooManyValues.Values, BoundValue{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: fmt.Sprint(i)})
	}
	cases := map[string]Binding{
		"too many values":   tooManyValues,
		"canary row":        {Values: []BoundValue{{Row: "canary-account-4412", Placeholder: "<tenant-value>", Value: "v"}}},
		"canary slot":       {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<CANARY-SECRET-7f3a91>", Value: "v"}}},
		"empty value":       {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>"}}},
		"huge value":        {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: strings.Repeat("a", MaxBoundValueBytes+1)}}},
		"nul value":         {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "a\x00b"}}},
		"invalid utf8":      {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "\xff\xfe"}}},
		"duplicate slot":    {Values: []BoundValue{{Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "a"}, {Row: "laptop/firewall", Placeholder: "<tenant-value>", Value: "b"}}},
		"grant row":         {PPPC: []PPPCGrant{{Row: "CANARY", Service: "x"}}},
		"grant requirement": {PPPC: []PPPCGrant{{Row: "laptop/privacy", Service: "x", Identity: CodeIdentity{CodeRequirement: strings.Repeat("a", maxCodeRequirementLength+1)}}}},
		"receiver":          {PPPC: []PPPCGrant{{Row: "laptop/privacy", Service: "x", Receiver: &CodeIdentity{Identifier: strings.Repeat("a", maxIdentifierLength+1)}}}},
	}
	service, repository, custody := newTestService(t)
	for name, binding := range cases {
		if err := ValidateBinding(binding); !errors.Is(err, ErrBindingInvalid) {
			t.Errorf("%s: ValidateBinding = %v", name, err)
		}
		if _, err := service.SaveBinding(context.Background(), ownerSession, binding); !errors.Is(err, ErrBindingInvalid) {
			t.Errorf("%s: SaveBinding = %v", name, err)
		} else {
			assertNoCanary(t, name+" error", err.Error())
		}
	}
	if len(repository.stored) != 0 || custody.sealCalls.Load() != 0 {
		t.Fatal("an invalid binding reached custody or storage")
	}
}

func TestSaveAndLoadSurfaceOnlyOpaqueErrors(t *testing.T) {
	service, repository, custody := newTestService(t)
	ctx := context.Background()
	custody.sealErr = errors.New("custody failed for CANARY-SECRET-7f3a91 canary-host.estate.invalid")
	if _, err := service.SaveBinding(ctx, ownerSession, canaryBinding(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("seal failure error = %v", err)
	} else {
		assertNoCanary(t, "seal error", err.Error())
	}
	custody.sealErr = nil
	if _, err := service.SaveBinding(ctx, ownerSession, canaryBinding(t)); err != nil {
		t.Fatal(err)
	}
	custody.openErr = errors.New("open failed for CANARY-SECRET-7f3a91")
	if _, err := service.LoadBinding(ctx, ownerSession, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open failure error = %v", err)
	} else {
		assertNoCanary(t, "open error", err.Error())
	}
	custody.openErr = nil
	repository.denied = true
	for name, call := range map[string]func() error{
		"save":  func() error { _, err := service.SaveBinding(ctx, ownerSession, canaryBinding(t)); return err },
		"load":  func() error { _, err := service.LoadBinding(ctx, ownerSession, 1); return err },
		"list":  func() error { _, err := service.ListBindings(ctx, ownerSession, 0, 5); return err },
		"serve": func() error { _, err := service.Export(ctx, ownerSession, currentRevision, TemplateLaptop); return err },
	} {
		if err := call(); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s without capability = %v, want ErrForbidden", name, err)
		}
	}
}

func TestListBindingsPagesDeterministically(t *testing.T) {
	service, _, _ := newTestService(t)
	ctx := context.Background()
	for range 5 {
		if _, err := service.SaveBinding(ctx, ownerSession, Binding{}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := service.ListBindings(ctx, ownerSession, 0, 2)
	if err != nil || len(first.Revisions) != 2 || first.NextCursor != 2 {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	second, _ := service.ListBindings(ctx, ownerSession, first.NextCursor, 2)
	last, _ := service.ListBindings(ctx, ownerSession, second.NextCursor, 2)
	if len(second.Revisions) != 2 || second.NextCursor != 4 || len(last.Revisions) != 1 || last.NextCursor != 0 {
		t.Fatalf("pages = %+v / %+v", second, last)
	}
	over := int64(testLimits(t).PageItems) + 1 // #nosec G115 -- the limits source bounds pageItems far below MaxInt64.
	for _, bad := range [][2]int64{{-1, 5}, {0, 0}, {0, over}} {
		if _, err := service.ListBindings(ctx, ownerSession, bad[0], int(bad[1])); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("list(%d,%d) = %v", bad[0], bad[1], err)
		}
	}
}

func TestExportAndDiffAreByteStableAndAudited(t *testing.T) {
	service, repository, _ := newTestService(t)
	ctx := context.Background()
	first, err := service.Export(ctx, ownerSession, currentRevision, TemplateServer)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := service.Export(ctx, ownerSession, currentRevision, TemplateServer)
	if !bytes.Equal(first.Body, second.Body) || first.Name != second.Name || first.Name != "brewmdm-macos-baseline-"+currentRevision+"-server.json" {
		t.Fatalf("export is not stable: %q", first.Name)
	}
	golden(t, "export_server.v1.golden.json", first.Body)
	diff, err := service.Diff(ctx, ownerSession, currentRevision, "2026.11.1")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := service.Diff(ctx, ownerSession, currentRevision, "2026.11.1")
	if !bytes.Equal(diff.Body, again.Body) || diff.Name != "brewmdm-macos-baseline-diff-"+currentRevision+"-to-2026.11.1.json" {
		t.Fatalf("diff is not stable: %q", diff.Name)
	}
	if !strings.Contains(string(diff.Body), `"server/content-caching"`) || strings.Contains(string(diff.Body), "7313") {
		t.Fatalf("diff = %s", diff.Body)
	}
	same, err := service.Diff(ctx, ownerSession, currentRevision, currentRevision)
	if err != nil || !strings.Contains(string(same.Body), `"entries": []`) {
		t.Fatalf("self diff = %s, %v", same.Body, err)
	}

	want := []AuditEvent{
		{Name: AuditExportServed, Template: TemplateServer, ManifestRevision: currentRevision, ResponseBytes: len(first.Body)},
		{Name: AuditExportServed, Template: TemplateServer, ManifestRevision: currentRevision, ResponseBytes: len(second.Body)},
		{Name: AuditDiffServed, ManifestRevision: currentRevision, ToRevision: "2026.11.1", ResponseBytes: len(diff.Body)},
		{Name: AuditDiffServed, ManifestRevision: currentRevision, ToRevision: "2026.11.1", ResponseBytes: len(again.Body)},
		{Name: AuditDiffServed, ManifestRevision: currentRevision, ToRevision: currentRevision, ResponseBytes: len(same.Body)},
	}
	if fmt.Sprintf("%+v", repository.audited) != fmt.Sprintf("%+v", want) {
		t.Fatalf("audit = %+v\nwant %+v", repository.audited, want)
	}

	listing, err := service.Revisions(ctx, ownerSession)
	if err != nil || !strings.Contains(string(listing), `"revision": "2026.11.1"`) || !strings.Contains(string(listing), `"digest": "sha256:`) {
		t.Fatalf("revisions = %s, %v", listing, err)
	}
}

func TestExportAndDiffRefuseUnknownInputsWithoutEchoing(t *testing.T) {
	service, repository, _ := newTestService(t)
	ctx := context.Background()
	for _, label := range []string{"2099.01.1", "CANARY-SECRET-7f3a91", "/Users/canary-owner/Library/private.db", ""} {
		_, exportErr := service.Export(ctx, ownerSession, label, TemplateLaptop)
		_, diffFrom := service.Diff(ctx, ownerSession, label, currentRevision)
		_, diffTo := service.Diff(ctx, ownerSession, currentRevision, label)
		for _, err := range []error{exportErr, diffFrom, diffTo} {
			if !errors.Is(err, ErrRevisionNotFound) && !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("label %q: error = %v", label, err)
				continue
			}
			assertNoCanary(t, "error", err.Error())
		}
	}
	if _, err := service.Export(ctx, ownerSession, currentRevision, Template("CANARY-SECRET-7f3a91")); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown template error = %v", err)
	} else {
		assertNoCanary(t, "template error", err.Error())
	}
	if len(repository.audited) != 0 {
		t.Fatalf("a refused request was audited as served: %+v", repository.audited)
	}
}

func TestExportAndDiffEnforceTheSizeBound(t *testing.T) {
	const bound = 4096
	if _, err := boundedDocument(make([]byte, bound+1), nil, bound); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized document error = %v", err)
	}
	if _, err := boundedDocument(make([]byte, bound), nil, bound); err != nil {
		t.Fatalf("document at the bound refused: %v", err)
	}
	if _, err := boundedDocument(nil, errors.New("CANARY-SECRET-7f3a91"), bound); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("producer failure error = %v", err)
	} else {
		assertNoCanary(t, "producer error", err.Error())
	}
	// The service applies the Owner API response cap, not a private constant.
	limits := testLimits(t)
	limits.ResponseBytes = 64
	small, err := NewService(&memoryRepository{}, newTestCustody(), newTwoRevisions(t), limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := small.Export(context.Background(), ownerSession, currentRevision, TemplateLaptop); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("export over the configured cap = %v, want ErrTooLarge", err)
	}
	if _, err := small.Diff(context.Background(), ownerSession, currentRevision, "2026.11.1"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("diff over the configured cap = %v, want ErrTooLarge", err)
	}
	if _, err := small.Revisions(context.Background(), ownerSession); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("revision list over the configured cap = %v, want ErrTooLarge", err)
	}
	// The published documents sit far below the real cap.
	bounds := testLimits(t)
	m := current(t)
	for _, template := range Templates {
		body, err := Export(m, template, nil)
		if err != nil || uint64(len(body)) > bounds.ResponseBytes/4 {
			t.Fatalf("%s export is %d bytes against a %d byte cap (%v)", template, len(body), bounds.ResponseBytes, err)
		}
	}
}

// TestCanariesNeverReachAnyBaselineSurface seeds canary values into a stored
// binding and then reads every surface the service offers: the stored columns,
// the binding page, export and diff bytes, filenames, every error and every
// audit event.
func TestCanariesNeverReachAnyBaselineSurface(t *testing.T) {
	service, repository, custody := newTestService(t)
	ctx := context.Background()
	if _, err := service.SaveBinding(ctx, ownerSession, canaryBinding(t)); err != nil {
		t.Fatal(err)
	}
	var surfaces []string
	add := func(name string, value any) { surfaces = append(surfaces, name+"\x00"+fmt.Sprint(value)) }

	for _, stored := range repository.stored {
		add("stored row", fmt.Sprintf("%+v", stored))
	}
	page, _ := service.ListBindings(ctx, ownerSession, 0, 10)
	encoded, _ := json.Marshal(page)
	add("binding page", string(encoded))
	for _, template := range Templates {
		file, err := service.Export(ctx, ownerSession, currentRevision, template)
		if err != nil {
			t.Fatal(err)
		}
		add("export bytes "+string(template), string(file.Body))
		add("export filename "+string(template), file.Name)
	}
	diff, err := service.Diff(ctx, ownerSession, currentRevision, "2026.11.1")
	if err != nil {
		t.Fatal(err)
	}
	add("diff bytes", string(diff.Body))
	add("diff filename", diff.Name)
	listing, _ := service.Revisions(ctx, ownerSession)
	add("revisions", string(listing))

	custody.sealErr = errors.New("seal CANARY-SECRET-7f3a91")
	_, sealErr := service.SaveBinding(ctx, ownerSession, canaryBinding(t))
	add("seal error", sealErr)
	custody.sealErr = nil
	custody.openErr = errors.New("open /Users/canary-owner/Library/private.db")
	_, openErr := service.LoadBinding(ctx, ownerSession, 1)
	add("open error", openErr)
	custody.openErr = nil
	_, labelErr := service.Export(ctx, ownerSession, "canary-account-4412", TemplateLaptop)
	add("label error", labelErr)
	_, invalid := service.SaveBinding(ctx, ownerSession, Binding{Values: []BoundValue{{Row: "canary-account-4412", Placeholder: "<tenant-value>", Value: "CANARY-SECRET-7f3a91"}}})
	add("invalid binding error", invalid)
	add("audit events", fmt.Sprintf("%+v", repository.audited))

	for _, surface := range surfaces {
		name, data, _ := strings.Cut(surface, "\x00")
		assertNoCanary(t, name, data)
	}
}

func TestNewServiceRequiresEveryDependency(t *testing.T) {
	if _, err := NewService(nil, newTestCustody(), PublishedCatalogue(), testLimits(t)); err == nil {
		t.Error("accepted a missing repository")
	}
	if _, err := NewService(&memoryRepository{}, nil, PublishedCatalogue(), testLimits(t)); err == nil {
		t.Error("accepted a missing custody")
	}
	if _, err := NewService(&memoryRepository{}, newTestCustody(), nil, testLimits(t)); err == nil {
		t.Error("accepted a missing catalogue")
	}
}

func TestNewServiceRefusesInvalidLimits(t *testing.T) {
	for name, mutate := range map[string]func(*adminapi.Limits){
		"no page":      func(l *adminapi.Limits) { l.PageItems = 0 },
		"no response":  func(l *adminapi.Limits) { l.ResponseBytes = 0 },
		"huge page":    func(l *adminapi.Limits) { l.PageItems = 1 << 40 },
		"huge capture": func(l *adminapi.Limits) { l.ResponseBytes = 1 << 40 },
	} {
		limits := testLimits(t)
		mutate(&limits)
		if _, err := NewService(&memoryRepository{}, newTestCustody(), PublishedCatalogue(), limits); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPublishedCatalogueServesOnlyPinnedRevisions(t *testing.T) {
	catalogue := PublishedCatalogue()
	revisions, err := catalogue.Revisions()
	if err != nil || len(revisions) == 0 || revisions[0].Revision != "2026.10.1" {
		t.Fatalf("revisions = %+v, %v", revisions, err)
	}
	if _, err := catalogue.Manifest("2026.10.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogue.Manifest("2099.01.1"); !errors.Is(err, ErrRevisionNotFound) {
		t.Fatalf("unpublished revision error = %v", err)
	}
	if _, err := catalogue.Manifest("../../etc/passwd"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("malformed revision error = %v", err)
	}
}
