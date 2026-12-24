package suppliedkey

import (
	_ "embed"
	"encoding/json"
)

//go:embed supplied-key-limits.v1.json
var limitsJSON []byte

type keyLimits struct {
	FormatVersion   int `json:"formatVersion"`
	RSAMinBits      int `json:"rsaMinBits"`
	RSAMaxBits      int `json:"rsaMaxBits"`
	RSAMinExponent  int `json:"rsaMinExponent"`
	RSAMaxExponent  int `json:"rsaMaxExponent"`
	MessageElements int `json:"messageElements"`
	MessageDepth    int `json:"messageDepth"`
}

var limits = func() keyLimits {
	var out keyLimits
	if json.Unmarshal(limitsJSON, &out) != nil || out.FormatVersion != 1 || out.RSAMinBits <= 0 || out.RSAMaxBits < out.RSAMinBits ||
		out.RSAMinExponent <= 1 || out.RSAMaxExponent < out.RSAMinExponent ||
		out.MessageElements <= 0 || out.MessageDepth <= 0 {
		panic("invalid embedded supplied key limits")
	}
	return out
}()

// MinimumRSABits is the narrowest RSA key Supported accepts.
func MinimumRSABits() int { return limits.RSAMinBits }
