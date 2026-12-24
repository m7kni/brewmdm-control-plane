package machineinfo

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
)

// These are local parser headroom budgets, not Apple protocol maxima.
//
//go:embed machineinfo-limits.v1.json
var limitsJSON []byte

type budgets struct {
	BodyBytes          int `json:"bodyBytes"`
	CMSBytes           int `json:"cmsBytes"`
	DERDepth           int `json:"derDepth"`
	DERElements        int `json:"derElements"`
	Certificates       int `json:"certificates"`
	CertificateBytes   int `json:"certificateBytes"`
	ChainDepth         int `json:"chainDepth"`
	SignedAttributes   int `json:"signedAttributes"`
	PlistBytes         int `json:"plistBytes"`
	XMLDepth           int `json:"xmlDepth"`
	XMLTokens          int `json:"xmlTokens"`
	DictionaryKeys     int `json:"dictionaryKeys"`
	KeyBytes           int `json:"keyBytes"`
	SerialBytes        int `json:"serialBytes"`
	UDIDBytes          int `json:"udidBytes"`
	ProductBytes       int `json:"productBytes"`
	VersionBytes       int `json:"versionBytes"`
	OSVersionBytes     int `json:"osVersionBytes"`
	UnknownScalarBytes int `json:"unknownScalarBytes"`
}

// MaximumBodyBytes is the tighter of this SAME verifier's versioned raw-body
// and CMS budgets. It grants no claim authority and introduces no new bound.
func (v *Verifier) MaximumBodyBytes() (int, error) {
	if !v.ready() {
		return 0, ErrUnavailable
	}
	n := min(v.limits.BodyBytes, v.limits.CMSBytes)
	if n <= 0 || n == int(^uint(0)>>1) {
		return 0, ErrUnavailable
	}
	return n, nil
}

// MaximumOSVersionBytes is this SAME verifier's versioned OS_VERSION budget.
// It grants no claim authority and introduces no new bound.
func (v *Verifier) MaximumOSVersionBytes() (int, error) {
	if !v.ready() || v.limits.OSVersionBytes <= 0 {
		return 0, ErrUnavailable
	}
	return v.limits.OSVersionBytes, nil
}

// OSVersionBudget is the versioned OS_VERSION byte budget, for configuration
// that must fit what a verifier admits. It grants no claim authority.
func OSVersionBudget() (int, error) {
	l, err := loadLimits()
	if err != nil {
		return 0, err
	}
	return l.OSVersionBytes, nil
}

func loadLimits() (budgets, error) {
	var b budgets
	d := json.NewDecoder(bytes.NewReader(limitsJSON))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil {
		return b, ErrUnavailable
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return b, ErrUnavailable
	}
	for _, n := range []int{b.BodyBytes, b.CMSBytes, b.DERDepth, b.DERElements, b.Certificates, b.CertificateBytes, b.ChainDepth, b.SignedAttributes, b.PlistBytes, b.XMLDepth, b.XMLTokens, b.DictionaryKeys, b.KeyBytes, b.SerialBytes, b.UDIDBytes, b.ProductBytes, b.VersionBytes, b.OSVersionBytes, b.UnknownScalarBytes} {
		if n <= 0 {
			return b, ErrUnavailable
		}
	}
	return b, nil
}
