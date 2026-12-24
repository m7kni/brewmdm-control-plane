package deliveryurl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type keyed []byte

func (k keyed) MDMDeliveryURLMACInTx(_ context.Context, _ pgx.Tx, binding []byte) ([sha256.Size]byte, error) {
	mac := hmac.New(sha256.New, k)
	_, _ = mac.Write(binding)
	return [sha256.Size]byte(mac.Sum(nil)), nil
}

type unavailable struct{}

var errCustody = errors.New("custody unavailable")

func (unavailable) MDMDeliveryURLMACInTx(context.Context, pgx.Tx, []byte) ([sha256.Size]byte, error) {
	return [sha256.Size]byte{}, errCustody
}

const lifetime = 30 * time.Minute

func newSigner(t *testing.T, authenticator Authenticator) *Signer {
	t.Helper()
	signer, err := NewSigner(authenticator, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newBinding() Binding {
	return Binding{Resource: ResourcePackageManifest, Delivery: uuid.New(), Revision: uuid.New(), Enrolment: uuid.New(), Generation: uuid.New()}
}

// AC2: access lasts 30 minutes and verifies only for the exact resource,
// delivery, revision, enrolment and generation it was signed for.
func TestAccessVerifiesOnlyItsOwnBindingWithinItsLifetime(t *testing.T) {
	ctx, signer, binding := t.Context(), newSigner(t, keyed("key")), newBinding()
	now := time.Date(2026, 11, 30, 12, 0, 0, 500, time.UTC)
	access, err := signer.Sign(ctx, nil, binding, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, at := range map[string]time.Time{"at once": now, "just before the end": now.Add(lifetime - time.Second)} {
		if err := signer.Verify(ctx, nil, binding, access, at); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, at := range map[string]time.Time{"at the end": now.Add(lifetime), "long after": now.Add(24 * time.Hour), "before it was signed": now.Add(-time.Minute)} {
		if err := signer.Verify(ctx, nil, binding, access, at); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v; want ErrRefused", name, err)
		}
	}
	for name, change := range map[string]func(*Binding){
		"resource":   func(b *Binding) { b.Resource = ResourcePackage },
		"delivery":   func(b *Binding) { b.Delivery = uuid.New() },
		"revision":   func(b *Binding) { b.Revision = uuid.New() },
		"enrolment":  func(b *Binding) { b.Enrolment = uuid.New() },
		"generation": func(b *Binding) { b.Generation = uuid.New() },
		"unknown":    func(b *Binding) { b.Resource = "asset" },
		"empty":      func(b *Binding) { b.Generation = uuid.Nil },
	} {
		foreign := binding
		change(&foreign)
		if err := signer.Verify(ctx, nil, foreign, access, now); !errors.Is(err, ErrRefused) {
			t.Errorf("another %s: %v; want ErrRefused", name, err)
		}
	}
	// A changed expiry under the same signature is refused, even within a lifetime.
	changed := access
	changed.expires--
	if err := signer.Verify(ctx, nil, binding, changed, now); !errors.Is(err, ErrRefused) {
		t.Errorf("a changed expiry: %v; want ErrRefused", err)
	}
	if err := newSigner(t, keyed("other")).Verify(ctx, nil, binding, access, now); !errors.Is(err, ErrRefused) {
		t.Errorf("another key: %v; want ErrRefused", err)
	}
}

// Access signed from another access ends with it.
func TestSignWithNeverExtendsTheFirstAccess(t *testing.T) {
	ctx, signer, manifest := t.Context(), newSigner(t, keyed("key")), newBinding()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	first, err := signer.Sign(ctx, nil, manifest, now)
	if err != nil {
		t.Fatal(err)
	}
	pkg := manifest
	pkg.Resource = ResourcePackage
	second, err := signer.SignWith(ctx, nil, pkg, first)
	if err != nil || second.Expires() != first.Expires() || second.Signature() == first.Signature() {
		t.Fatalf("package access = %s (%v); want the manifest's expiry %s and its own signature", second.Expires(), err, first.Expires())
	}
	if err := signer.Verify(ctx, nil, pkg, second, now.Add(lifetime-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := signer.Verify(ctx, nil, pkg, second, now.Add(lifetime)); !errors.Is(err, ErrRefused) {
		t.Fatalf("package access after the manifest's end: %v; want ErrRefused", err)
	}
	if _, err := signer.SignWith(ctx, nil, pkg, Access{}); !errors.Is(err, ErrRefused) {
		t.Fatalf("signing with no access: %v; want ErrRefused", err)
	}
}

// Each segment has one spelling: what parses is exactly what was issued.
func TestParseAccessAcceptsOnlyCanonicalSegments(t *testing.T) {
	access, err := newSigner(t, keyed("key")).Sign(t.Context(), nil, newBinding(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAccess(access.Expires(), access.Signature())
	if err != nil || parsed != access {
		t.Fatalf("round trip = %v, %v", parsed, err)
	}
	for _, expires := range []string{"", "0", "-1", "+1764504000", "01764504000", "1764504000 ", "1e9", "9223372036854775808"} {
		if _, err := ParseAccess(expires, access.Signature()); !errors.Is(err, ErrRefused) {
			t.Errorf("expiry %q: %v; want ErrRefused", expires, err)
		}
	}
	signature := access.Signature()
	for _, bad := range []string{"", signature[:42], signature + "A", signature[:42] + "=", strings.Repeat("/", 43), signature[:42] + "\n"} {
		if _, err := ParseAccess(access.Expires(), bad); !errors.Is(err, ErrRefused) {
			t.Errorf("signature %q: %v; want ErrRefused", bad, err)
		}
	}
	// 43 characters hold 258 bits; the two spare bits must be zero.
	zero := Access{expires: access.expires}
	if _, err := ParseAccess(zero.Expires(), zero.Signature()[:42]+"B"); !errors.Is(err, ErrRefused) {
		t.Errorf("a signature with spare bits set: %v; want ErrRefused", err)
	}
}

func TestOptionalAccessAuthenticatesPublicationLookup(t *testing.T) {
	ctx, signer, binding := t.Context(), newSigner(t, keyed("key")), newBinding()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	binding.Publication = Publication{Activation: uuid.New(), Offer: uuid.New()}
	binding.ConfigurationRevision, binding.ActivationRevision = uuid.New(), uuid.New()
	access, err := signer.Sign(ctx, nil, binding, now)
	if err != nil {
		t.Fatal("could not sign the optional declaration binding")
	}
	parsed, err := ParseAccess(access.Expires(), access.Signature())
	if err != nil || parsed.Publication() != binding.Publication || signer.Verify(ctx, nil, binding, parsed, now) != nil {
		t.Fatal("optional access did not round-trip")
	}
	mac, suffix, _ := strings.Cut(parsed.Signature(), ".")
	for name, mutate := range map[string]func(*Binding){
		"configuration assignment": func(b *Binding) { b.Delivery = uuid.New() },
		"configuration revision":   func(b *Binding) { b.ConfigurationRevision = uuid.New() },
		"activation revision":      func(b *Binding) { b.ActivationRevision = uuid.New() },
		"activation assignment":    func(b *Binding) { b.Publication.Activation = uuid.New() },
		"offer":                    func(b *Binding) { b.Publication.Offer = uuid.New() },
		"catalogue revision":       func(b *Binding) { b.Revision = uuid.New() },
	} {
		changed := binding
		mutate(&changed)
		other, err := signer.Sign(ctx, nil, changed, now)
		if err != nil {
			t.Fatalf("could not sign a second synthetic binding for %s", name)
		}
		otherMAC, _, _ := strings.Cut(other.Signature(), ".")
		if otherMAC == mac || !errors.Is(signer.Verify(ctx, nil, changed, parsed, now), ErrRefused) {
			t.Errorf("did not bind %s", name)
		}
	}
	for _, malformed := range []string{mac + ".", mac + "." + suffix + "=", mac + ".." + suffix, mac + "." + suffix[:len(suffix)-1] + "\n"} {
		if _, err := ParseAccess(access.Expires(), malformed); !errors.Is(err, ErrRefused) {
			t.Error("accepted a malformed publication lookup suffix")
		}
	}
}

func TestSignerFailsClosed(t *testing.T) {
	for name, build := range map[string]func() (*Signer, error){
		"no custody":    func() (*Signer, error) { return NewSigner(nil, lifetime) },
		"no lifetime":   func() (*Signer, error) { return NewSigner(keyed("key"), 0) },
		"part a second": func() (*Signer, error) { return NewSigner(keyed("key"), 1500*time.Millisecond) },
	} {
		if signer, err := build(); err == nil || signer != nil {
			t.Errorf("%s: a signer was built", name)
		}
	}
	signer, now := newSigner(t, unavailable{}), time.Now()
	if _, err := signer.Sign(t.Context(), nil, newBinding(), now); !errors.Is(err, errCustody) {
		t.Errorf("sign without custody = %v", err)
	}
	access, err := newSigner(t, keyed("key")).Sign(t.Context(), nil, newBinding(), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.Verify(t.Context(), nil, newBinding(), access, now); !errors.Is(err, errCustody) || errors.Is(err, ErrRefused) {
		t.Errorf("verify without custody = %v; want the custody error, not a refusal", err)
	}
	if _, err := newSigner(t, keyed("key")).Sign(t.Context(), nil, Binding{}, now); !errors.Is(err, ErrRefused) {
		t.Errorf("sign an empty binding = %v", err)
	}
	if err := (*Signer)(nil).Verify(t.Context(), nil, newBinding(), access, now); !errors.Is(err, ErrRefused) {
		t.Errorf("nil signer = %v", err)
	}
}
