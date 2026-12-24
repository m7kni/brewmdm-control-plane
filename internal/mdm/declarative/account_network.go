package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"golang.org/x/net/idna"
)

// closedDeclarationTypes covers account, network, managed app and Watch
// enrolment declarations. These payloads reference credentials or certificates
// through com.apple.asset.credential.* declarations and follow closed shapes:
//
//   - every nested key must be one the pinned Apple schema describes (an
//     unknown key such as IncomingServer.Password is refused, not passed on);
//   - a member Apple leaves free-form (VendorConfig, ProviderConfiguration,
//     AdditionalHTTPHeaderFields) may not carry a key the one key-name masking
//     rule (internal/auditexport) treats as secret, at any depth;
//   - every asset reference that resolves must name an asset declaration of a
//     type Apple's assettypes metadata accepts for that key.
//
// Other declaration types keep the open nested-key behaviour; widening this
// set is a separate, reviewed change.
var closedDeclarationTypes = map[string]struct{}{
	"com.apple.configuration.account.caldav":              {},
	"com.apple.configuration.account.carddav":             {},
	"com.apple.configuration.account.exchange":            {},
	"com.apple.configuration.account.google":              {},
	"com.apple.configuration.account.ldap":                {},
	"com.apple.configuration.account.mail":                {},
	"com.apple.configuration.account.subscribed-calendar": {},
	"com.apple.configuration.app.managed":                 {},
	"com.apple.configuration.network.dns-proxy":           {},
	"com.apple.configuration.network.dns-settings":        {},
	"com.apple.configuration.network.relay":               {},
	"com.apple.configuration.watch.enrollment":            {},
	"com.apple.configuration.webcontent-filter.plugin":    {},
}

func closedDeclarationType(declarationType string) bool {
	_, closed := closedDeclarationTypes[declarationType]
	return closed
}

// Fixed refusal reasons: a refusal names the key path, never a value.
const (
	undescribedKeyReason   = "Apple's schema does not describe this key"
	undescribedValueReason = "the value is not of the type Apple's schema describes for this key"
	credentialKeyReason    = "a credential belongs in an asset declaration, not in the configuration payload" // #nosec G101 -- a refusal reason, not a credential.
)

// describedKind reports whether a decoded JSON value has the type the pinned
// schema gives a key. "any" accepts every value; its content is scanned for
// secret names instead. An unknown schema type accepts only a scalar, so a
// dictionary or array is never passed on unread.
func describedKind(valueType string, raw any) bool {
	switch valueType {
	case "any":
		return true
	case "string", "data", "date":
		_, ok := raw.(string)
		return ok
	case "integer", "real":
		switch raw.(type) {
		case float64, json.Number:
			return true
		}
		return false
	case "boolean":
		_, ok := raw.(bool)
		return ok
	case "dictionary":
		_, ok := raw.(map[string]any)
		return ok
	case "array":
		_, ok := raw.([]any)
		return ok
	}
	switch raw.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}

const (
	invalidHostReason = "the value must be a hostname or IP address without a port or path"
	invalidIPReason   = "the value must be an IP address"
	invalidURLReason  = "the value must be a well-formed absolute server URL"
	httpsURLReason    = "the server URL must use HTTPS"
)

// endpointRefusal applies the native endpoint shapes described by the pinned
// account, DNS, relay and content-filter declarations. Match patterns and
// vendor dictionaries are not endpoint fields. All reasons are fixed strings.
func endpointRefusal(field schema.BuilderField, text string) string {
	switch field.WireKey {
	case "CalendarURL", "ManifestURL", "EnrollmentProfileURL":
		return serverURLRefusal(text, false, true)
	case "ServerURL":
		doh := field.Path == "DNSSettings.ServerURL"
		return serverURLRefusal(text, doh, doh)
	case "HTTP2RelayURL", "HTTP3RelayURL":
		return serverURLRefusal(text, true, false)
	case "SignInURL", "TokenRequestURL", "URLStringProbe", "PrivacyPassIssuerURL":
		return serverURLRefusal(text, false, false)
	case "ServerAddress": // The plug-in accepts an IP address, hostname or URL.
		if strings.Contains(text, "://") {
			return serverURLRefusal(text, false, false)
		}
		return hostRefusal(text)
	case "HostName", "ExternalHostName", "ServerName":
		return hostRefusal(text)
	case "ServerAddressesElement":
		if !isIPAddress(text) {
			return invalidIPReason
		}
	}
	return ""
}

var (
	endpointHostname = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))
	// Literal ASCII DNS names may have adjacent internal hyphens outside
	// the IDNA encoding convention. Check the label edges separately.
	endpointASCIIDNS = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true), idna.CheckHyphens(false))
)

func isIPAddress(text string) bool {
	ip, err := netip.ParseAddr(text)
	return err == nil && ip.Zone() == ""
}

func validHostname(text string) bool {
	// The terminal root dot in a fully qualified name is not a host label.
	name := strings.TrimSuffix(text, ".")
	if name == "" || strings.HasSuffix(name, ".") {
		return false
	}
	profile := endpointHostname
	if strings.IndexFunc(name, func(r rune) bool { return r > unicode.MaxASCII }) < 0 {
		profile = endpointASCIIDNS
	}
	ascii, err := profile.ToASCII(name)
	if err != nil {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(ascii, "."), ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		// An ASCII-encoded IDNA label still needs the strict checks on
		// its decoded form, even alongside ordinary literal DNS labels.
		if strings.HasPrefix(strings.ToLower(label), "xn--") {
			if _, err := endpointHostname.ToASCII(label); err != nil {
				return false
			}
		}
	}
	return true
}

func hostRefusal(text string) string {
	if strings.Contains(text, "@") {
		return credentialKeyReason
	}
	if !isIPAddress(text) && !validHostname(text) {
		return invalidHostReason
	}
	return ""
}

func serverURLRefusal(text string, allowTemplate, httpsOnly bool) string {
	// net/url accepts relative paths and some characters it would escape on
	// output. Check the input itself; we store it unchanged, not URL.String().
	if strings.IndexFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		strings.ContainsAny(text, "\\\"<>^`|") {
		return invalidURLReason
	}
	if strings.ContainsAny(text, "{}") {
		var ok bool
		if !allowTemplate {
			return invalidURLReason
		}
		text, ok = templateURLForValidation(text)
		if !ok {
			return invalidURLReason
		}
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return invalidURLReason
	}
	if parsed.User != nil {
		return credentialKeyReason
	}
	if httpsOnly && parsed.Scheme != "https" {
		return httpsURLReason
	}
	if strings.HasPrefix(parsed.Host, "[") {
		if ip, err := netip.ParseAddr(parsed.Hostname()); err != nil || !ip.Is6() {
			return invalidURLReason
		}
	} else if !validHostname(parsed.Hostname()) {
		return invalidURLReason
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16) // A transport port is an unsigned 16-bit value.
		if err != nil || number == 0 {
			return invalidURLReason
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return invalidURLReason
	}
	// Parse leaves RawQuery untouched; check its escapes without interpreting
	// its separators or names. An @ in the path or query is not userinfo.
	if _, err := url.PathUnescape(parsed.RawQuery); err != nil {
		return invalidURLReason
	}
	return ""
}

// RFC 6570 expression syntax, used by the DNS-over-HTTPS and relay fields.
// Use a literal placeholder to check URL structure, not to expand variables.
var templateExpression = func() *regexp.Regexp {
	const varchar = `(?:[A-Za-z0-9_]|%[0-9A-Fa-f]{2})`
	const variable = varchar + `+(?:\.` + varchar + `+)*(?::[1-9][0-9]{0,3}|\*)?`
	return regexp.MustCompile(`\{[+#./;?&]?` + variable + `(?:,` + variable + `)*\}`)
}()

func templateURLForValidation(text string) (string, bool) {
	// A leading path, query or fragment expansion may vanish if none of
	// its variables is set. Only a literal delimiter fixes the boundary
	// for everything that follows, including when those expansions vanish.
	const boundary = "/?#"
	expressions := templateExpression.FindAllStringIndex(text, -1)
	var urlText strings.Builder
	end := 0
	authorityDelimited := false
	for _, span := range expressions {
		literal := text[end:span[0]]
		if strings.ContainsAny(literal, "{}") {
			return "", false
		}
		if end == 0 {
			_, suffix, ok := strings.Cut(literal, "://")
			if !ok {
				return "", false
			}
			authorityDelimited = strings.ContainsAny(suffix, boundary)
		} else if !authorityDelimited && literal != "" {
			if !strings.ContainsRune(boundary, rune(literal[0])) {
				return "", false
			}
			authorityDelimited = true
		}
		op := text[span[0]+1]
		if !authorityDelimited && !strings.ContainsRune(boundary, rune(op)) {
			return "", false
		}
		urlText.WriteString(literal)
		if strings.ContainsRune("#./;?&", rune(op)) {
			urlText.WriteByte(op)
		}
		urlText.WriteByte('x')
		end = span[1]
	}
	tail := text[end:]
	if strings.ContainsAny(tail, "{}") || (!authorityDelimited && tail != "" && !strings.ContainsRune(boundary, rune(tail[0]))) {
		return "", false
	}
	urlText.WriteString(tail)
	return urlText.String(), true
}

// userPasswordAssetType is the asset that carries an account's user name and
// password (assets/credential.userpassword.yaml at the pinned revision).
const userPasswordAssetType = assetstorage.UserPassword

// scepAssetType and identityAssetType carry a SCEP challenge and a PKCS#12
// password in their data (com.apple.credential.scep and
// com.apple.credential.identity).
const (
	scepAssetType     = assetstorage.SCEP
	identityAssetType = assetstorage.Identity
)

// inlineAssetTypes are asset declarations whose data is carried in the
// declaration payload itself. Apple's user identity asset defines FullName and
// EmailAddress and no Reference or Authentication, so it takes no uploaded
// bytes and the server derives nothing for it.
var inlineAssetTypes = map[string]struct{}{
	"com.apple.asset.useridentity": {},
}

// InlineAssetType reports whether the asset declaration type carries its data
// inline and so has no stored file.
func InlineAssetType(declarationType string) bool {
	_, inline := inlineAssetTypes[declarationType]
	return inline
}

var errCredentialAssetInvalid = fmt.Errorf("%w: credential asset data is not an Apple user name and password credential", errDeclarationValidation)

// validateAssetContent checks the data of a new asset declaration whose data
// is a credential. A user name and password asset must use exactly a media
// type from Apple's asset-content-types for its Reference (application/json,
// no parameters) and be exactly one JSON object of the pinned
// com.apple.credential.usernameandpassword type: a non-empty string UserName,
// an optional string Password, member names in Apple's exact case, no
// repeated member, nothing else and nothing after the object. A token walk
// decides this, because encoding/json matches names without regard to case and
// keeps the last of a repeated member. Errors are fixed strings, so a refusal
// never carries the data.
func validateAssetContent(declarationType, contentType string, content []byte) error {
	switch declarationType {
	case scepAssetType:
		return validateCredentialDocument(contentType, content, declarationType, scepMembers)
	case identityAssetType:
		return validateCredentialDocument(contentType, content, declarationType, identityMembers)
	}
	if declarationType != userPasswordAssetType {
		return nil
	}
	if !slices.Contains(schema.AssetContentTypes[declarationType]["Reference"], contentType) {
		return errCredentialAssetInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errCredentialAssetInvalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return errCredentialAssetInvalid
		}
		name, ok := token.(string)
		if !ok || seen[name] || (name != "UserName" && name != "Password") {
			return errCredentialAssetInvalid
		}
		seen[name] = true
		token, err = decoder.Token()
		if err != nil {
			return errCredentialAssetInvalid
		}
		value, ok := token.(string)
		if !ok || (name == "UserName" && value == "") {
			return errCredentialAssetInvalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seen["UserName"] {
		return errCredentialAssetInvalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errCredentialAssetInvalid
	}
	return nil
}

// assetReference is one asset identifier a closed declaration names, with the
// asset types Apple's assettypes metadata accepts at that key.
type assetReference struct {
	keyPath    string
	identifier string
	accepted   []string
}

// closedAssetReferences lists the asset references of a closed declaration
// payload, found through the generated catalogue paths, so a reference inside
// an array element or a nested dictionary is found as well.
func closedAssetReferences(declarationType string, payload map[string]any) ([]assetReference, error) {
	if !closedDeclarationType(declarationType) {
		return nil, nil
	}
	accepted := schema.AssetReferenceTypes[declarationType]
	if len(accepted) == 0 {
		return nil, nil
	}
	index, err := loadNestedKeyIndex()
	if err != nil {
		return nil, err
	}
	children, ok := index[declarationType]
	if !ok {
		return nil, nil
	}
	seen := map[string]bool{}
	var references []assetReference
	add := func(keyPath string, raw any, types []string) {
		if identifier, ok := raw.(string); ok && identifier != "" && !seen[keyPath] {
			seen[keyPath] = true
			references = append(references, assetReference{keyPath: keyPath, identifier: identifier, accepted: types})
		}
	}
	walk := nestedKeyWalk{children: children, anyPlatform: true, visit: func(field schema.BuilderField, keyPath string, raw any) {
		types := accepted[field.Path]
		if len(types) == 0 {
			return
		}
		if entries, ok := raw.([]any); ok {
			for position, entry := range entries {
				add(fmt.Sprintf("%s[%d]", keyPath, position), entry, types)
			}
			return
		}
		add(keyPath, raw, types)
	}}
	walk.object("", "", payload)
	sort.Slice(references, func(left, right int) bool { return references[left].keyPath < references[right].keyPath })
	return references, nil
}

// validateAssetReferenceTypes refuses a closed declaration whose asset
// reference resolves to a declaration Apple does not accept at that key: a
// non-asset, or an asset of another type (a data asset where a user name and
// password credential is required). A reference that resolves to nothing is
// left alone: the builder's dependency read already reports it as missing,
// and the asset may be authored after the account.
//
// Decision (#1511, backlog sweep): creating an asset does not re-check the
// declarations that already name it. A type mismatch fails at delivery, and the
// next revision of the naming declaration is refused here.
func validateAssetReferenceTypes(ctx context.Context, tx pgx.Tx, declarationType string, payload map[string]any) error {
	references, err := closedAssetReferences(declarationType, payload)
	if err != nil {
		return err
	}
	for _, reference := range references {
		var declarationClass, referencedType string
		err := tx.QueryRow(ctx, `SELECT declaration_class, declaration_type FROM mdm_declarations WHERE identifier = $1`, reference.identifier).Scan(&declarationClass, &referencedType)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if declarationClass != "asset" || !slices.Contains(reference.accepted, referencedType) {
			return fmt.Errorf("%w: asset reference %q names a declaration Apple does not accept there", errDeclarationValidation, reference.keyPath)
		}
	}
	return nil
}
