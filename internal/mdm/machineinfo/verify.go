package machineinfo

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // Register SHA-384/SHA-512 for crypto.Hash.New in CMS verification.
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

//go:embed apple_root.pem
var publicRoot []byte

const anchorPin = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"

// Verifier is deliberately not configurable. In particular, it cannot acquire
// system roots, fetch AIA, accept a caller clock, or infer an OS context.
type Verifier struct {
	rootDER []byte
	anchor  [32]byte
	limits  budgets
	now     func() time.Time
	legacy  *legacyAnchors
}

func NewVerifier() (*Verifier, error) {
	b, rest := pem.Decode(publicRoot)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrUnavailable
	}
	digest := sha256.Sum256(b.Bytes)
	if hex.EncodeToString(digest[:]) != anchorPin {
		return nil, ErrUnavailable
	}
	root, e := x509.ParseCertificate(b.Bytes)
	if e != nil || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 || !bytes.Equal(root.RawSubject, root.RawIssuer) {
		return nil, ErrUnavailable
	}
	l, e := loadLimits()
	if e != nil {
		return nil, e
	}
	legacy, e := loadLegacyAnchors(root)
	if e != nil {
		return nil, e
	}
	return &Verifier{rootDER: bytes.Clone(root.Raw), anchor: digest, limits: l, now: time.Now, legacy: legacy}, nil
}

func (v *Verifier) ready() bool {
	return v != nil && v.now != nil && len(v.rootDER) > 0 && v.anchor == sha256.Sum256(v.rootDER) && v.limits.CMSBytes > 0
}

func (v *Verifier) Verify(ctx context.Context, input []byte) (VerifiedClaims, error) {
	if !v.ready() {
		return VerifiedClaims{}, refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	doc, chain, e := v.verifySignedDocument(ctx, input, v.limits)
	if e != nil {
		return VerifiedClaims{}, e
	}
	serial, udid, observations, e := parseDocument(doc.content, v.limits)
	if e != nil {
		return VerifiedClaims{}, refusedAs(obs.CauseADEEnrolMachineInfoDocument, e)
	}
	if ctx.Err() != nil {
		return VerifiedClaims{}, refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	proof := &claimProof{owner: v, policy: policyID, legacy: doc.hash == crypto.SHA1, serial: serial, udid: udid, metadata: observations.metadata, setup: observations.setup, evidence: Evidence{CMSDigest: doc.wireDigest, SignerDigest: sha256.Sum256(doc.signer.Raw), AnchorDigest: v.anchor, PolicyID: policyID, Assurance: assurance}}
	for _, c := range chain {
		proof.chain = append(proof.chain, bytes.Clone(c.Raw))
	}
	return VerifiedClaims{proof: proof}, nil
}

// verifySignedDocument authenticates CMS after the caller has checked readiness.
func (v *Verifier) verifySignedDocument(ctx context.Context, input []byte, limits budgets) (*signedDocument, []*x509.Certificate, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	if len(input) > limits.BodyBytes || len(input) > limits.CMSBytes {
		return nil, nil, errBudget()
	}
	// No retained aliases to caller-owned input, certificates or plist bytes.
	raw := bytes.Clone(input)
	der, e := normaliseBER(raw, limits)
	if e != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoEncoding, e)
	}
	if e := walkDER(der, limits); e != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoEncoding, e)
	}
	doc, e := parseCMS(der, limits)
	if e != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoCMSStructure, e)
	}
	var chain []*x509.Certificate
	if doc.hash == crypto.SHA1 {
		chain, e = v.checkLegacyChain(doc.signer, doc.certificates, v.now())
	} else {
		chain, e = v.checkChain(doc.signer, doc.certificates, v.now())
	}
	if e != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoChain, e)
	}
	if e = doc.verifySignature(); e != nil {
		return nil, nil, refusedAs(obs.CauseADEEnrolMachineInfoSignature, e)
	}
	doc.wireDigest = sha256.Sum256(raw)
	return doc, chain, nil
}

// Recheck revalidates the full retained chain at the actual server clock after
// waits. It does not reclassify CMS signingTime as freshness or query assignment.
func (v *Verifier) Recheck(ctx context.Context, c VerifiedClaims) error {
	if !v.ready() {
		return refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	if ctx == nil || ctx.Err() != nil {
		return refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	p := c.proof
	if p == nil || p.owner != v || p.policy != policyID || p.evidence.PolicyID != policyID || p.evidence.AnchorDigest != v.anchor || len(p.chain) == 0 || len(p.chain) > v.limits.ChainDepth {
		return refusedAs(obs.CauseADEEnrolMachineInfoClaimsProof, ErrInvalidSignature)
	}
	certs := make([]*x509.Certificate, 0, len(p.chain))
	for _, raw := range p.chain {
		cert, e := x509.ParseCertificate(raw)
		if e != nil {
			return refusedAs(obs.CauseADEEnrolMachineInfoClaimsProof, ErrInvalidSignature)
		}
		certs = append(certs, cert)
	}
	if sha256.Sum256(certs[0].Raw) != p.evidence.SignerDigest {
		return refusedAs(obs.CauseADEEnrolMachineInfoClaimsProof, ErrInvalidSignature)
	}
	check := v.checkChain
	if p.legacy {
		check = v.checkLegacyChain
	}
	if _, e := check(certs[0], certs[1:], v.now()); e != nil {
		return refusedAs(obs.CauseADEEnrolMachineInfoChain, e)
	}
	if ctx.Err() != nil {
		return refusedAs(obs.CauseADEEnrolMachineInfoUnavailable, ErrUnavailable)
	}
	return nil
}

func (v *Verifier) checkChain(leaf *x509.Certificate, certs []*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !supportedKey(leaf.PublicKey) {
		return nil, ErrInvalidSignature
	}
	root, e := x509.ParseCertificate(v.rootDER)
	if e != nil {
		return nil, ErrUnavailable
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, c := range certs {
		// Path building verifies with each candidate's key, so one that no valid
		// path could use is left out.
		if !bytes.Equal(c.Raw, root.Raw) && supportedKey(c.PublicKey) {
			intermediates.AddCert(c)
		}
	}
	chains, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if e != nil {
		return nil, ErrInvalidSignature
	}
	for _, chain := range chains {
		if len(chain) > v.limits.ChainDepth || !bytes.Equal(chain[len(chain)-1].Raw, root.Raw) {
			continue
		}
		valid := true
		for i, c := range chain {
			if now.Before(c.NotBefore) || now.After(c.NotAfter) {
				valid = false
				break
			}
			if i == len(chain)-1 {
				continue
			} // Only the exact pinned root's self-signature is exempt.
			if !supportedKey(c.PublicKey) || !issuedAlgorithm(c.SignatureAlgorithm, chain[i+1].PublicKey) || !issuedParameters(c, chain[i+1].PublicKey) {
				valid = false
				break
			}
		}
		if valid {
			return chain, nil
		}
	}
	return nil, ErrUnsupported
}

func supportedKey(key any) bool { return suppliedkey.Supported(key) }
func issuedAlgorithm(a x509.SignatureAlgorithm, issuer any) bool {
	switch k := issuer.(type) {
	case *rsa.PublicKey:
		return supportedKey(k) && (a == x509.SHA256WithRSA || a == x509.SHA384WithRSA || a == x509.SHA512WithRSA)
	case *ecdsa.PublicKey:
		return (k.Curve == elliptic.P256() && a == x509.ECDSAWithSHA256) || (k.Curve == elliptic.P384() && a == x509.ECDSAWithSHA384) || (k.Curve == elliptic.P521() && a == x509.ECDSAWithSHA512)
	}
	return false
}

func verifyDigestSignature(cert *x509.Certificate, h crypto.Hash, signed, signature []byte) error {
	d := h.New()
	d.Write(signed)
	digest := d.Sum(nil)
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(k, h, digest, signature) == nil {
			return nil
		}
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, signature) {
			return nil
		}
	}
	return ErrInvalidSignature
}
