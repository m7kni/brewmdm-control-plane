package machineinfo

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	protocol "github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

// ErrAccountDrivenFamily identifies a signed account-driven request whose
// product is outside the supported model families.
var ErrAccountDrivenFamily = errors.New("account-driven model family is unsupported")

// AccountDrivenClaims holds the family and certificate bindings of a verified
// account-driven request. It makes no assertion about the Managed Apple Account.
type AccountDrivenClaims struct {
	Family       string
	SignerSHA256 [32]byte
	AnchorSHA256 [32]byte
}

// VerifyAccountDriven verifies the attached CMS request and interprets the
// account-driven plist. Its VERSION is an OS build and cannot prove eligibility
// by OS version.
func (v *Verifier) VerifyAccountDriven(ctx context.Context, input []byte) (AccountDrivenClaims, error) {
	if !v.ready() {
		return AccountDrivenClaims{}, ErrUnavailable
	}
	limits := v.limits
	limits.BodyBytes = min(limits.BodyBytes, int(protocol.AccountDrivenV1RequestBodyBytes))
	limits.CMSBytes = min(limits.CMSBytes, int(protocol.AccountDrivenV1SignatureBytes))
	limits.Certificates = min(limits.Certificates, int(protocol.AccountDrivenV1MaximumCertificates))
	// The CMS parser already requires exactly one SignerInfo.
	doc, _, err := v.verifySignedDocument(ctx, input, limits)
	if err != nil {
		return AccountDrivenClaims{}, err
	}
	family, err := accountDrivenFamily(doc.content, limits)
	if err != nil {
		return AccountDrivenClaims{}, err
	}
	if ctx.Err() != nil {
		return AccountDrivenClaims{}, ErrUnavailable
	}
	return AccountDrivenClaims{
		Family:       family,
		SignerSHA256: sha256.Sum256(doc.signer.Raw),
		AnchorSHA256: v.anchor,
	}, nil
}

func accountDrivenFamily(raw []byte, limits budgets) (string, error) {
	fields, err := parsePlistFields(raw, limits)
	if err != nil {
		return "", err
	}
	// Apple documents three fields for this ceremony. Reject other request
	// shapes, including ADE MachineInfo carrying SERIAL and UDID.
	if len(fields) != 3 {
		return "", ErrInvalidDocument
	}
	for _, key := range []string{"LANGUAGE", "PRODUCT", "VERSION"} {
		field := fields[key]
		if field.kind != "string" || strings.TrimSpace(field.text) == "" {
			return "", ErrInvalidDocument
		}
	}
	product := fields["PRODUCT"].text
	if len(product) > limits.ProductBytes || len(fields["VERSION"].text) > limits.VersionBytes {
		return "", errBudget()
	}
	_, family, _, ok := platform.ClassifyProduct(product, "")
	if !ok {
		return "", ErrAccountDrivenFamily
	}
	switch family {
	case platform.FamilyMac, platform.FamilyIPhone, platform.FamilyIPad:
		return family, nil
	default:
		return "", ErrAccountDrivenFamily
	}
}
