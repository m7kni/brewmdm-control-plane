package declarative

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
)

const dataAssetType = "com.apple.asset.data"

// RequestsPublicDataAsset identifies the explicit Apple None mode in a save.
// The save transaction validates the complete reference and its use; this
// predicate only distinguishes an external reference from an upload.
func RequestsPublicDataAsset(declarationClass, declarationType string, raw []byte) bool {
	if declarationClass != "asset" || declarationType != dataAssetType {
		return false
	}
	payload, err := decodeDeclarationPayload(raw)
	return err == nil && requestsNoAssetAuthentication(payload)
}

func requestsNoAssetAuthentication(payload map[string]any) bool {
	auth, _ := payload["Authentication"].(map[string]any)
	mode, _ := auth["Type"].(string)
	return mode == "None"
}

// validatePublicDataAsset admits only public reference metadata, not uploads
// or arbitrary declaration members. It never resolves, fetches or serves the
// URL: integrity metadata travels with the reference for the device to verify.
func validatePublicDataAsset(payload map[string]any, raw []byte, assetOrigin string) error {
	host := publicDataAssetHost(payload, raw)
	private, err := url.Parse(assetOrigin)
	if host == "" || err != nil || private.Hostname() == "" || strings.EqualFold(host, strings.TrimSuffix(private.Hostname(), ".")) {
		return errDeclarationValidation
	}
	return nil
}

// publicDataAssetHost validates the exact public reference shape without
// resolving it. The save also checks the host against the private listener.
func publicDataAssetHost(payload map[string]any, raw []byte) string {
	auth, _ := payload["Authentication"].(map[string]any)
	ref, _ := payload["Reference"].(map[string]any)
	if len(payload) != 2 || len(auth) != 1 || len(ref) != 4 || !requestsNoAssetAuthentication(payload) {
		return ""
	}
	// Read the exact Apple key and integer, without case-insensitive struct
	// matching or the rounded float64 in the validation map.
	var wire map[string]map[string]json.RawMessage
	var size int64
	if json.Unmarshal(raw, &wire) != nil || json.Unmarshal(wire["Reference"]["Size"], &size) != nil || size <= 0 {
		return ""
	}
	mediaType, _ := ref["ContentType"].(string)
	switch mediaType {
	case "text/plain", "application/json", "application/octet-stream", "application/zip",
		"application/plist", "application/x-plist", "application/xml", "text/xml":
	default:
		return ""
	}
	hash, _ := ref["Hash-SHA-256"].(string)
	digest, err := hex.DecodeString(hash)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != hash {
		return ""
	}
	address, _ := ref["DataURL"].(string)
	return publicDataAssetURLHost(address)
}

func publicDataAssetURLHost(address string) string {
	external, err := url.Parse(address)
	if err != nil || external.Scheme != "https" || external.Opaque != "" || external.User != nil ||
		external.RawQuery != "" || external.ForceQuery || strings.Contains(address, "#") || external.String() != address {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(external.Hostname(), "."))
	ascii, err := endpointASCIIDNS.ToASCII(host)
	if err != nil || ascii != host || !strings.Contains(host, ".") || !validHostname(host) || isIPAddress(host) {
		return ""
	}
	return host
}
