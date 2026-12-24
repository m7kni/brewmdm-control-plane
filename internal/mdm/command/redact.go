package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/micromdm/plist"
)

const appRedemptionCodeKey = "UnusedRedemptionCode"

var secretResultCodes = map[string]string{
	appRedemptionCodeKey:         "apps-books.redemption-code",
	"FDE_PersonalRecoveryKeyCMS": "filevault.prk-cms",
	"EncryptedNewRecoveryKey":    "filevault.rotate-reply",
	"FileVaultUnlock":            "filevault.unlock",
	// The Activation Lock bypass code leaves every durable result copy; only
	// its sealed escrow row keeps it (internal/mdm/activationlock).
	"ActivationLockBypassCode": "activation-lock.bypass-code",
}

// RedactResult returns only re-marshalled plist bytes. A malformed or oversized
// input is reduced to a digest marker; no caller receives its original bytes.
func RedactResult(raw []byte) []byte {
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return unparseableResult(raw)
	}
	result, _, err := parseResultPlist(raw)
	if err != nil {
		return unparseableResult(raw)
	}
	return redactParsedResult(raw, result)
}

// RedactAndExtractFileVaultResult shares one bounded parse. Its second result
// must stay inside the authenticated command transaction and be cleared there.
func RedactAndExtractFileVaultResult(raw []byte, requestType string) ([]byte, filevault.SecretResult) {
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return unparseableResult(raw), filevault.SecretResult{}
	}
	parsed, encodedSecretKey, err := parseResultPlist(raw)
	if err != nil {
		return unparseableResult(raw), filevault.SecretResult{}
	}
	secrets := ExtractFileVaultSecrets(parsed, requestType)
	if encodedSecretKey {
		clear(secrets.CMS)
		secrets.CMS = nil
		secrets.CMSPresent = false
		secrets.EmptyRawCMS = false
		secrets.UnexpectedSecretKey = true
	} else if secrets.EmptyRawCMS {
		clear(secrets.CMS)
		secrets.CMS = nil
	}
	return redactParsedResult(raw, parsed), secrets
}

func ExtractFileVaultSecrets(parsed map[string]any, requestType string) filevault.SecretResult {
	var result filevault.SecretResult
	var visit func(any, []string)
	visit = func(value any, path []string) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				childPath := append(append([]string(nil), path...), key)
				if _, isSecret := secretResultCodes[key]; isSecret {
					if key == activationLockBypassCodeKey || key == appRedemptionCodeKey {
						// Not FileVault material: redaction removes the key.
						continue
					}
					switch {
					case requestType == "SecurityInfo" && key == "FDE_PersonalRecoveryKeyCMS" && len(childPath) == 2 && path[0] == "SecurityInfo":
						if cms, ok := child.([]byte); ok {
							result.CMS = append([]byte(nil), cms...)
							result.CMSPresent = true
							result.EmptyRawCMS = len(cms) == 0
						} else {
							result.UnexpectedSecretKey = true
						}
					case requestType == "RotateFileVaultKey" && key == "EncryptedNewRecoveryKey" && len(childPath) == 2 && path[0] == "RotateResult":
						if cms, ok := child.([]byte); ok {
							result.CMS = append([]byte(nil), cms...)
							result.CMSPresent = true
							result.EmptyRawCMS = len(cms) == 0
							result.Rotate = true
						} else {
							result.UnexpectedSecretKey = true
						}
					default:
						result.UnexpectedSecretKey = true
					}
					continue
				}
				visit(child, childPath)
			}
		case []any:
			childPath := append(append([]string(nil), path...), "[]")
			for _, child := range typed {
				visit(child, childPath)
			}
		}
	}
	visit(parsed, nil)
	if requestType == "SecurityInfo" {
		if info, ok := parsed["SecurityInfo"].(map[string]any); ok {
			if value, present := info["FDE_PersonalRecoveryKeyDeviceKey"]; present {
				result.DeviceKeyPresent = true
				result.DeviceKey, _ = value.(string)
			}
			result.FDEEnabled, _ = info["FDE_Enabled"].(bool)
			result.HasPersonalRecoveryKey, _ = info["FDE_HasPersonalRecoveryKey"].(bool)
		}
	}
	return result
}

func redactParsedResult(raw []byte, result map[string]any) []byte {
	codes := map[string]bool{}
	redactResultValue(result, codes)
	// The device cannot supply our marker as an untrusted passthrough value.
	delete(result, "BrewMDMRedacted")
	delete(result, "BrewMDMOriginalSHA256")
	if len(codes) != 0 {
		ordered := []string{"filevault.prk-cms", "filevault.rotate-reply", "filevault.unlock", "activation-lock.bypass-code", "apps-books.redemption-code"}
		removed := make([]string, 0, len(codes))
		for _, code := range ordered {
			if codes[code] {
				removed = append(removed, code)
			}
		}
		result["BrewMDMRedacted"] = removed
	}
	encoded, err := plist.Marshal(result)
	if err != nil {
		return unparseableResult(raw)
	}
	for key := range secretResultCodes {
		needle := []byte(key)
		if key == activationLockBypassCodeKey || key == appRedemptionCodeKey {
			// Only a re-marshalled dictionary key counts as a leak for
			// these fields; do not match inside ordinary values.
			needle = []byte("<key>" + key + "</key>")
		}
		if bytes.Contains(encoded, needle) {
			return unparseableResult(raw)
		}
	}
	return encoded
}

func redactResultValue(value any, codes map[string]bool) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if code, secret := secretResultCodes[key]; secret {
				delete(typed, key)
				codes[code] = true
				continue
			}
			redactResultValue(child, codes)
		}
	case []any:
		for _, child := range typed {
			redactResultValue(child, codes)
		}
	}
}

// redactAppConfigurationResult keeps nothing the device wrote about an app
// configuration, because an error can echo configuration values in arbitrary
// fields. A refused item leaves its name, status, error domain and code, so that
// the command history can explain it.
func redactAppConfigurationResult(raw []byte) []byte {
	marker := []byte("BREWMDM-REDACTED:ApplicationConfiguration")
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return marker
	}
	parsed, _, err := parseResultPlist(raw)
	if err != nil {
		return marker
	}
	refused, _ := refusedSettings(parsed)
	if len(refused) == 0 {
		return marker
	}
	items := make([]map[string]any, 0, len(refused))
	for _, setting := range refused {
		item := map[string]any{"Item": setting.item, "Status": setting.status}
		if setting.code != nil {
			item["ErrorChain"] = setting.chain()
		}
		items = append(items, item)
	}
	encoded, err := plist.Marshal(map[string]any{"BrewMDMRedacted": []string{"app-configuration"}, "Settings": items})
	if err != nil {
		return marker
	}
	return encoded
}

// chain is an ErrorChain that holds the error's code and domain, and none of the
// device's own text. The error must have a code.
func (e deviceError) chain() []map[string]any {
	entry := map[string]any{}
	// The code was read as an integer, so one of these always parses.
	if code, err := strconv.ParseInt(*e.code, 10, 64); err == nil {
		entry["ErrorCode"] = code
	} else if code, err := strconv.ParseUint(*e.code, 10, 64); err == nil {
		entry["ErrorCode"] = code
	}
	if e.domain != nil {
		entry["ErrorDomain"] = *e.domain
	}
	return []map[string]any{entry}
}

// redactHostedInstallResult keeps the digest of a reply to a hosted install and,
// so that a refusal can be explained, the device's first error code with one of
// Apple's known domains, or OtherErrorDomain.
// A device can echo the signed package URL in a description or an unknown key,
// so nothing else of the reply is kept.
func redactHostedInstallResult(raw []byte) []byte {
	digest := sha256.Sum256(raw)
	kept := map[string]any{
		"BrewMDMRedacted":       []string{hostedInstallReply},
		"BrewMDMOriginalSHA256": hex.EncodeToString(digest[:]),
	}
	if len(raw) <= maximumResultsBytes {
		if parsed, _, err := parseResultPlist(raw); err == nil {
			if refused := firstDeviceError(parsed["ErrorChain"]); refused.code != nil {
				kept["ErrorChain"] = refused.hosted().chain()
			}
		}
	}
	encoded, _ := plist.Marshal(kept)
	return encoded
}

func unparseableResult(raw []byte) []byte {
	return resultRedactionMarker(raw, "unparseable")
}

func resultRedactionMarker(raw []byte, reason string) []byte {
	digest := sha256.Sum256(raw)
	encoded, _ := plist.Marshal(map[string]any{
		"BrewMDMRedacted":       []string{reason},
		"BrewMDMOriginalSHA256": hex.EncodeToString(digest[:]),
	})
	return encoded
}

// One bounded XML parse builds the value tree and rejects decoded duplicate
// keys before any map can shadow one. Binary plists remain unparseable because
// they cannot provide the same duplicate-key guarantee.
func parseResultPlist(raw []byte) (map[string]any, bool, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	token, err := nextResultToken(decoder)
	if err != nil {
		return nil, false, err
	}
	start, ok := token.(xml.StartElement)
	if !ok || start.Name.Local != "plist" {
		return nil, false, errors.New("result is not an XML plist")
	}
	var encodedSecretKey bool
	value, err := parseResultElement(decoder, raw, start, 0, &encodedSecretKey)
	if err != nil {
		return nil, false, err
	}
	if _, err := nextResultToken(decoder); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("result has trailing content")
	}
	result, ok := value.(map[string]any)
	if !ok {
		return nil, false, errors.New("result is not a dictionary")
	}
	return result, encodedSecretKey, nil
}

func nextResultToken(decoder *xml.Decoder) (xml.Token, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch value := token.(type) {
		case xml.Comment, xml.ProcInst, xml.Directive:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
			return nil, errors.New("unexpected result text")
		default:
			return token, nil
		}
	}
}

func parseResultElement(decoder *xml.Decoder, raw []byte, start xml.StartElement, depth int, encodedSecretKey *bool) (any, error) {
	if depth > 64 {
		return nil, errors.New("result nesting exceeds limit")
	}
	switch start.Name.Local {
	case "plist":
		token, err := nextResultToken(decoder)
		if err != nil {
			return nil, err
		}
		child, ok := token.(xml.StartElement)
		if !ok || child.Name.Local != "dict" {
			return nil, errors.New("result root is not a dictionary")
		}
		value, err := parseResultElement(decoder, raw, child, depth+1, encodedSecretKey)
		if err != nil {
			return nil, err
		}
		if token, err = nextResultToken(decoder); err != nil {
			return nil, err
		}
		if end, ok := token.(xml.EndElement); !ok || end.Name.Local != "plist" {
			return nil, errors.New("result plist has multiple roots")
		}
		return value, nil
	case "dict":
		value := map[string]any{}
		for {
			token, err := nextResultToken(decoder)
			if err != nil {
				return nil, err
			}
			if _, end := token.(xml.EndElement); end {
				return value, nil
			}
			keyStart, ok := token.(xml.StartElement)
			if !ok || keyStart.Name.Local != "key" {
				return nil, errors.New("result dictionary key expected")
			}
			keyStartOffset := decoder.InputOffset()
			key, err := readResultScalar(decoder, keyStart)
			if err != nil {
				return nil, err
			}
			rawKey := raw[keyStartOffset:decoder.InputOffset()]
			closingTagStart := bytes.LastIndex(rawKey, []byte("</"))
			if _, secret := secretResultCodes[key]; secret && (closingTagStart < 0 || !bytes.Equal(rawKey[:closingTagStart], []byte(key))) {
				*encodedSecretKey = true
			}
			if _, duplicate := value[key]; duplicate {
				return nil, errors.New("duplicate result dictionary key")
			}
			token, err = nextResultToken(decoder)
			if err != nil {
				return nil, err
			}
			child, ok := token.(xml.StartElement)
			if !ok {
				return nil, errors.New("result dictionary value expected")
			}
			value[key], err = parseResultElement(decoder, raw, child, depth+1, encodedSecretKey)
			if err != nil {
				return nil, err
			}
		}
	case "array":
		value := []any{}
		for {
			token, err := nextResultToken(decoder)
			if err != nil {
				return nil, err
			}
			if _, end := token.(xml.EndElement); end {
				return value, nil
			}
			child, ok := token.(xml.StartElement)
			if !ok {
				return nil, errors.New("result array value expected")
			}
			item, err := parseResultElement(decoder, raw, child, depth+1, encodedSecretKey)
			if err != nil {
				return nil, err
			}
			value = append(value, item)
		}
	case "string":
		return readResultScalar(decoder, start)
	case "integer":
		value, err := readResultScalar(decoder, start)
		if err != nil {
			return nil, err
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "-") {
			return strconv.ParseInt(value, 10, 64)
		}
		return strconv.ParseUint(value, 10, 64)
	case "real":
		value, err := readResultScalar(decoder, start)
		if err != nil {
			return nil, err
		}
		return strconv.ParseFloat(strings.TrimSpace(value), 64)
	case "data":
		value, err := readResultScalar(decoder, start)
		if err != nil {
			return nil, err
		}
		encoded := strings.NewReplacer("\t", "", "\n", "", " ", "", "\r", "").Replace(value)
		return base64.StdEncoding.DecodeString(encoded)
	case "date":
		value, err := readResultScalar(decoder, start)
		if err != nil {
			return nil, err
		}
		return time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	case "true", "false":
		token, err := nextResultToken(decoder)
		if err != nil {
			return nil, err
		}
		if end, ok := token.(xml.EndElement); !ok || end.Name != start.Name {
			return nil, errors.New("result boolean has nested markup")
		}
		return start.Name.Local == "true", nil
	default:
		return nil, errors.New("unsupported result element")
	}
}

// Read scalar content on the same decoder. DecodeElement and Skip would
// silently traverse nested XML without the result depth check seeing it.
func readResultScalar(decoder *xml.Decoder, start xml.StartElement) (string, error) {
	var value strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch item := token.(type) {
		case xml.CharData:
			value.Write(item)
		case xml.EndElement:
			if item.Name != start.Name {
				return "", errors.New("result scalar is incomplete")
			}
			return value.String(), nil
		default:
			return "", errors.New("result scalar has nested markup")
		}
	}
}
