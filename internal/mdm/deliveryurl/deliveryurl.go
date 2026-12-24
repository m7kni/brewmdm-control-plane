// Package deliveryurl is the per-delivery signed URL contract for MDM resources
// a device fetches without its MDM identity: catalogue packages and their
// manifests (#1132), and the off-network assets of #407 when its ingress is
// decided.
//
// A URL carries an expiry and a signature. The signature authenticates one
// Binding: the resource, the exact revision, the enrolment and the
// authentication generation it was issued to. The verifier rebuilds the binding
// from its own record of the delivery, never from the URL, so a URL moved to
// another resource, delivery or generation fails. A signature grants nothing on
// its own: the caller also checks that the delivery is still authorised now.
// Signatures are bearer material. Never log or store one.
package deliveryurl

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Resource is the closed set of things a signed URL can name.
type Resource string

const (
	// ResourcePackageManifest is a hosted package's install manifest.
	ResourcePackageManifest Resource = "package-manifest"
	// ResourcePackage is a hosted package's bytes.
	ResourcePackage Resource = "package"
)

// ErrRefused is the one refusal of a URL: malformed, expired, or signed for
// anything but this binding.
var ErrRefused = errors.New("signed delivery URL refused")

// Publication is the pair of lookup IDs a declaration URL needs beyond its
// configuration assignment. They are untrusted until Verify succeeds.
type Publication struct {
	Activation, Offer uuid.UUID
}

func (p Publication) valid() bool { return p.Activation != uuid.Nil && p.Offer != uuid.Nil }

// Binding is what one URL was issued for. Command delivery leaves the
// publication and declaration revisions empty. Optional delivery uses the
// configuration assignment as Delivery and binds both declaration revisions.
type Binding struct {
	Resource                                  Resource
	Delivery, Revision, Enrolment, Generation uuid.UUID
	Publication                               Publication
	ConfigurationRevision, ActivationRevision uuid.UUID
}

func (b Binding) valid() bool {
	if (b.Resource != ResourcePackageManifest && b.Resource != ResourcePackage) ||
		b.Delivery == uuid.Nil || b.Revision == uuid.Nil || b.Enrolment == uuid.Nil || b.Generation == uuid.Nil {
		return false
	}
	if b.Publication == (Publication{}) {
		return b.ConfigurationRevision == uuid.Nil && b.ActivationRevision == uuid.Nil
	}
	return b.Publication.valid() && b.ConfigurationRevision != uuid.Nil && b.ActivationRevision != uuid.Nil
}

// canonical frames the binding and its expiry. Every part has one spelling and
// none can hold the separator.
func (b Binding) canonical(expires int64) []byte {
	fields := [][]byte{
		[]byte("brewmdm.mdm-delivery-url/v1"), []byte(b.Resource), []byte(b.Delivery.String()), []byte(b.Revision.String()),
		[]byte(b.Enrolment.String()), []byte(b.Generation.String()), []byte(strconv.FormatInt(expires, 10)),
	}
	if b.Publication.valid() {
		fields = append(fields, []byte(b.Publication.Activation.String()), []byte(b.Publication.Offer.String()),
			[]byte(b.ConfigurationRevision.String()), []byte(b.ActivationRevision.String()))
	}
	return bytes.Join(fields, []byte{'\n'})
}

// Access is the two URL segments: the expiry in Unix seconds and the signature.
type Access struct {
	expires     int64
	signature   [sha256.Size]byte
	publication Publication
}

// Expires is the expiry segment.
func (a Access) Expires() string { return strconv.FormatInt(a.expires, 10) }

// Signature is the signature segment, including the optional declaration's
// lookup suffix. The entire segment is bearer material.
func (a Access) Signature() string {
	mac := base64.RawURLEncoding.EncodeToString(a.signature[:])
	if !a.publication.valid() {
		return mac
	}
	var lookup [2 * len(uuid.UUID{})]byte
	copy(lookup[:], a.publication.Activation[:])
	copy(lookup[len(uuid.UUID{}):], a.publication.Offer[:])
	return mac + "." + base64.RawURLEncoding.EncodeToString(lookup[:])
}

// Publication returns optional declaration lookup IDs, not yet authorised.
func (a Access) Publication() Publication { return a.publication }

// ParseAccess reads the two URL segments. Each has exactly one spelling.
func ParseAccess(expires, signature string) (Access, error) {
	seconds, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || seconds <= 0 || strconv.FormatInt(seconds, 10) != expires {
		return Access{}, ErrRefused
	}
	mac, lookup, optional := strings.Cut(signature, ".")
	encoding := base64.RawURLEncoding.Strict()
	if len(mac) != encoding.EncodedLen(sha256.Size) {
		return Access{}, ErrRefused
	}
	raw, err := encoding.DecodeString(mac)
	if err != nil || len(raw) != sha256.Size {
		return Access{}, ErrRefused
	}
	access := Access{expires: seconds}
	copy(access.signature[:], raw)
	if optional {
		size := len(uuid.UUID{})
		if len(lookup) != encoding.EncodedLen(2*size) {
			return Access{}, ErrRefused
		}
		raw, err := encoding.DecodeString(lookup)
		if err != nil || len(raw) != 2*size {
			return Access{}, ErrRefused
		}
		access.publication = Publication{Activation: uuid.UUID(raw[:size]), Offer: uuid.UUID(raw[size:])}
		if !access.publication.valid() {
			return Access{}, ErrRefused
		}
	}
	return access, nil
}

// Authenticator computes the MAC of a canonical binding under deployment
// custody (crypto.InstanceDEKManager). It reads custody on the caller's
// transaction, so signing while a command is sent takes no second connection.
type Authenticator interface {
	MDMDeliveryURLMACInTx(ctx context.Context, tx pgx.Tx, binding []byte) ([sha256.Size]byte, error)
}

// Signer issues and verifies URLs that live at most lifetime.
type Signer struct {
	authenticator Authenticator
	lifetime      time.Duration
}

// NewSigner needs custody and a whole, positive number of seconds.
func NewSigner(authenticator Authenticator, lifetime time.Duration) (*Signer, error) {
	if authenticator == nil || lifetime < time.Second || lifetime%time.Second != 0 {
		return nil, errors.New("signed delivery URLs need custody and a lifetime")
	}
	return &Signer{authenticator: authenticator, lifetime: lifetime}, nil
}

// Sign issues access to the binding for one lifetime from now.
func (s *Signer) Sign(ctx context.Context, tx pgx.Tx, binding Binding, now time.Time) (Access, error) {
	if s == nil {
		return Access{}, ErrRefused
	}
	return s.sign(ctx, tx, binding, now.Add(s.lifetime).Unix())
}

// SignWith issues access to another resource of the same delivery that ends
// when access does, so following one URL to the next never extends either. The
// caller verified access first.
func (s *Signer) SignWith(ctx context.Context, tx pgx.Tx, binding Binding, access Access) (Access, error) {
	if s == nil || access.expires <= 0 {
		return Access{}, ErrRefused
	}
	return s.sign(ctx, tx, binding, access.expires)
}

func (s *Signer) sign(ctx context.Context, tx pgx.Tx, binding Binding, expires int64) (Access, error) {
	if !binding.valid() || expires <= 0 {
		return Access{}, ErrRefused
	}
	mac, err := s.authenticator.MDMDeliveryURLMACInTx(ctx, tx, binding.canonical(expires))
	if err != nil {
		return Access{}, err
	}
	return Access{expires: expires, signature: mac, publication: binding.Publication}, nil
}

// Verify refuses access that has expired at now, claims more than one lifetime,
// or was not signed for exactly this binding. Any error but ErrRefused is
// custody being unavailable.
func (s *Signer) Verify(ctx context.Context, tx pgx.Tx, binding Binding, access Access, now time.Time) error {
	if s == nil || !binding.valid() || access.publication != binding.Publication ||
		access.expires <= now.Unix() || access.expires > now.Add(s.lifetime).Unix() {
		return ErrRefused
	}
	mac, err := s.authenticator.MDMDeliveryURLMACInTx(ctx, tx, binding.canonical(access.expires))
	if err != nil {
		return err
	}
	if !hmac.Equal(mac[:], access.signature[:]) {
		return ErrRefused
	}
	return nil
}
