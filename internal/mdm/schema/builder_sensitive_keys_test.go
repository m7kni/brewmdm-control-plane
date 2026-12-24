package schema

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

// BMC-0414. auditexport.SensitiveKey is the one Go key-name masking list; the
// Owner diff-with-values read and the audit export both call it. This test
// proves it against the generated builder catalogue: every key whose name or
// help text marks it as secret-bearing must be masked, and the keys that only
// mention a secret word (a boolean, an enum, a URL, an asset reference) are
// listed in testdata/sensitive_key_classification_v1.json and must stay
// visible. The web builder reads the same fixture and catalogue.

type sensitiveKeyClassification struct {
	NotMasked          map[string]string `json:"notMasked"`
	KnownGaps          map[string]string `json:"knownGaps"`
	MaskedByPath       map[string]string `json:"maskedByPath"`
	SyntheticMasked    []string          `json:"syntheticMasked"`
	SyntheticNotMasked []string          `json:"syntheticNotMasked"`
}

// The candidate rule is written out here, independently of the production
// list, so a candidate the production list misses cannot hide itself.
var (
	sensitiveCandidateName = regexp.MustCompile(`(?i)secret|token|passw|phrase|credential|privatekey|sharedkey|challenge|cookie|authoriz|additionalhttpheaders`)
	sensitiveCandidateWord = regexp.MustCompile(`(?i)(^|[^a-z])(pin|psk|ppk|pwd)([^a-z]|$)`)
	sensitiveCandidateHelp = regexp.MustCompile(`(?i)secret|pre-?shared|passphrase|private key|pkcs ?#?12|\.p12|\bPIN\b`)
	// A binary field of a PKCS #12 type holds the identity, whatever the
	// field's own help says.
	sensitiveCandidateTypeHelp = regexp.MustCompile(`(?i)pkcs ?#?12`)
)

func loadSensitiveClassification(t *testing.T) sensitiveKeyClassification {
	t.Helper()
	raw, err := os.ReadFile("testdata/sensitive_key_classification_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var classification sensitiveKeyClassification
	if err := json.Unmarshal(raw, &classification); err != nil {
		t.Fatal(err)
	}
	return classification
}

// secretMarkedCatalogueKeys returns every catalogue wire key whose name
// mentions a secret word, or whose scalar help text says it holds one, with the
// value types it appears under.
func secretMarkedCatalogueKeys(t *testing.T) (marked map[string]map[string]bool, all map[string]bool) {
	t.Helper()
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	marked = map[string]map[string]bool{}
	all = map[string]bool{}
	for _, summary := range catalogue.Types {
		descriptor, found, err := LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil || !found {
			t.Fatalf("descriptor %s/%s: found=%t err=%v", summary.Family, summary.Schema, found, err)
		}
		for _, field := range descriptor.Type.Fields {
			all[field.WireKey] = true
			scalar := field.ValueType == "string" || field.ValueType == "data" || field.ValueType == "any"
			byName := sensitiveCandidateName.MatchString(field.WireKey) || sensitiveCandidateWord.MatchString(splitCamel(field.WireKey))
			byHelp := scalar && sensitiveCandidateHelp.MatchString(field.Help)
			byTypeHelp := field.ValueType == "data" && sensitiveCandidateTypeHelp.MatchString(descriptor.Type.Help)
			if byName || byHelp || byTypeHelp {
				if marked[field.WireKey] == nil {
					marked[field.WireKey] = map[string]bool{}
				}
				marked[field.WireKey][field.ValueType] = true
			}
		}
	}
	return marked, all
}

// splitCamel puts a space at each camelCase and acronym boundary so a short
// word such as PIN can be matched as a word and not inside "Mapping".
func splitCamel(key string) string {
	runes := []rune(key)
	var out strings.Builder
	for index, r := range runes {
		if index > 0 {
			prev := runes[index-1]
			lowerThenUpper := (prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9') && r >= 'A' && r <= 'Z'
			acronymEnd := prev >= 'A' && prev <= 'Z' && r >= 'A' && r <= 'Z' && index+1 < len(runes) && runes[index+1] >= 'a' && runes[index+1] <= 'z'
			if lowerThenUpper || acronymEnd {
				out.WriteByte(' ')
			}
		}
		out.WriteRune(r)
	}
	return out.String()
}

func TestSensitiveKeyMaskingCoversEveryCatalogueSecret(t *testing.T) {
	classification := loadSensitiveClassification(t)
	marked, all := secretMarkedCatalogueKeys(t)
	if len(marked) < 60 {
		t.Fatalf("the catalogue yielded only %d secret-marked keys; the enumeration is broken", len(marked))
	}

	// The masked set over the WHOLE catalogue must equal the marked set minus
	// the deliberate exclusions, in both directions: a secret left visible and
	// an accidental substring hit (BackupSkipSys) both fail.
	var unmasked, overMasked, accidental []string
	for key := range all {
		_, deliberate := classification.NotMasked[key]
		_, knownGap := classification.KnownGaps[key]
		_, byPath := classification.MaskedByPath[key]
		if (deliberate && knownGap) || (deliberate && byPath) || (knownGap && byPath) {
			t.Errorf("%s is listed in more than one of notMasked, knownGaps and maskedByPath", key)
		}
		gap := knownGap || byPath
		masked := auditexport.SensitiveKey(key)
		types, isMarked := marked[key]
		switch {
		case isMarked && !deliberate && !gap && !masked:
			unmasked = append(unmasked, key+" "+joinKeys(types))
		case isMarked && (deliberate || gap) && masked:
			overMasked = append(overMasked, key)
		case !isMarked && masked:
			accidental = append(accidental, key)
		}
	}
	sort.Strings(unmasked)
	sort.Strings(overMasked)
	sort.Strings(accidental)
	if len(unmasked) > 0 {
		t.Errorf("secret-marked catalogue keys the masking list lets through (mask them, or classify them in sensitive_key_classification_v1.json with a reason):\n  %s", strings.Join(unmasked, "\n  "))
	}
	if len(overMasked) > 0 {
		t.Errorf("deliberately visible catalogue keys the masking list over-masks:\n  %s", strings.Join(overMasked, "\n  "))
	}
	if len(accidental) > 0 {
		t.Errorf("catalogue keys the masking list masks although nothing marks them secret (an accidental substring hit):\n  %s", strings.Join(accidental, "\n  "))
	}

	// A classification entry must be a catalogue key that is still
	// secret-marked, with a reason; otherwise it has rotted or never applied.
	for _, list := range []map[string]string{classification.NotMasked, classification.KnownGaps, classification.MaskedByPath} {
		for key, reason := range list {
			if !all[key] {
				t.Errorf("classification names %q, which is not a catalogue key", key)
			} else if marked[key] == nil {
				t.Errorf("classification names %q, which nothing marks as secret any more: remove it", key)
			}
			if strings.TrimSpace(reason) == "" {
				t.Errorf("classification entry %q has no reason", key)
			}
		}
	}
}

func TestSensitiveKeyMaskingNamedSecrets(t *testing.T) {
	classification := loadSensitiveClassification(t)
	marked, _ := secretMarkedCatalogueKeys(t)

	// The ones that motivated BMC-0414, named so a regression reads plainly.
	for _, key := range []string{"Challenge", "PPK", "SharedSecret", "sharedSecret", "Password", "CertificatePassword", "XAuthPassword", "Token", "RegistrationToken", "Passwords", "Identity"} {
		if marked[key] == nil {
			t.Errorf("%s is not in the catalogue enumeration", key)
		}
		if !auditexport.SensitiveKey(key) {
			t.Errorf("%s is a secret-bearing catalogue key and is not masked", key)
		}
	}
	for _, key := range classification.SyntheticMasked {
		if !auditexport.SensitiveKey(key) {
			t.Errorf("%s must be masked by name", key)
		}
	}
	for _, key := range classification.SyntheticNotMasked {
		if auditexport.SensitiveKey(key) {
			t.Errorf("%s must not be masked: it only resembles a secret word", key)
		}
	}
	for _, key := range []string{"AllowPasswordSync", "TokenRequestURL", "OAuthTokenRequestURL", "forcePIN", "PasswordEncryption", "allowPasswordAutoFill"} {
		if auditexport.SensitiveKey(key) {
			t.Errorf("%s is a boolean, enum or URL and must stay visible", key)
		}
	}
	// knownGaps is for a secret key that a name-only rule cannot mask without
	// hiding unrelated keys. The list is empty. An entry must stay visible by name.
	for key := range classification.KnownGaps {
		if auditexport.SensitiveKey(key) {
			t.Errorf("%s is a known gap and must not be masked by name alone", key)
		}
	}
	// BMC-0431: a maskedByPath key stays visible by name (PayloadContent is
	// also every profile's payload array) and is masked by a path rule on at
	// least one catalogue payload type.
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	for key := range classification.MaskedByPath {
		if auditexport.SensitiveMember(key, auditexport.KindString) {
			t.Errorf("%s is masked by path and must not be masked by name", key)
		}
		covered := false
		for _, summary := range catalogue.Types {
			covered = covered || auditexport.SensitivePath(summary.PayloadType, key)
		}
		if !covered {
			t.Errorf("%s is listed as maskedByPath but no path rule masks it on any catalogue payload type", key)
		}
	}
}

// BMC-0431. Every data-typed certificate or key field of the generated
// catalogue is masked by payload type plus key path (or by name), and every
// PayloadContent that is a payload array or dictionary stays visible. The
// candidate rule is written out here, independently of the rules file: a
// data field whose key names a certificate, a data PayloadContent (only the
// certificate payloads have one), or a data field whose help names PKCS #12,
// a .p12 or a private key.
var certificateFieldHelp = regexp.MustCompile(`(?i)pkcs ?#?12|\.p12|private key`)

func TestSensitivePathMasksEveryCatalogueCertificateField(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	var unmasked, nested, arrays []string
	candidates := 0
	for _, summary := range catalogue.Types {
		descriptor, found, err := LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil || !found {
			t.Fatalf("descriptor %s/%s: found=%t err=%v", summary.Family, summary.Schema, found, err)
		}
		payloadType := descriptor.Type.PayloadType
		for _, field := range descriptor.Type.Fields {
			if field.WireKey == "PayloadContent" && field.ValueType != "data" {
				if auditexport.SensitivePath(payloadType, field.WireKey) || auditexport.SensitiveMember(field.WireKey, auditexport.KindArray) || auditexport.SensitiveMember(field.WireKey, auditexport.KindObject) {
					arrays = append(arrays, payloadType+" "+field.Path+" ("+field.ValueType+")")
				}
				continue
			}
			if field.ValueType != "data" {
				continue
			}
			if !strings.Contains(strings.ToLower(field.WireKey), "certificate") && field.WireKey != "PayloadContent" && !certificateFieldHelp.MatchString(field.Help) {
				continue
			}
			candidates++
			if auditexport.SensitiveMember(field.WireKey, auditexport.KindString) {
				continue
			}
			if field.Path != field.WireKey {
				nested = append(nested, payloadType+" "+field.Path)
				continue
			}
			if !auditexport.SensitivePath(payloadType, field.WireKey) {
				unmasked = append(unmasked, payloadType+" "+field.Path)
			}
		}
	}
	if candidates < 7 {
		t.Fatalf("the catalogue yielded only %d certificate data fields; the enumeration is broken", candidates)
	}
	sort.Strings(unmasked)
	sort.Strings(nested)
	sort.Strings(arrays)
	if len(unmasked) > 0 {
		t.Errorf("certificate or key data fields neither the name rule nor a path rule masks (add a paths entry to internal/auditexport/sensitive_key_rules.json):\n  %s", strings.Join(unmasked, "\n  "))
	}
	if len(nested) > 0 {
		t.Errorf("certificate data fields below the top level of their payload; path rules name a top-level key only, so widen the rule first:\n  %s", strings.Join(nested, "\n  "))
	}
	if len(arrays) > 0 {
		t.Errorf("payload arrays or dictionaries masked by path or name; they must stay visible:\n  %s", strings.Join(arrays, "\n  "))
	}
	// The ones that motivated BMC-0431, named so a regression reads plainly.
	for _, rule := range [][2]string{{"com.apple.security.pkcs12", "PayloadContent"}, {"com.apple.eas.account", "Certificate"}} {
		if !auditexport.SensitivePath(rule[0], rule[1]) {
			t.Errorf("%s %s must be masked by path", rule[0], rule[1])
		}
	}
	for _, payloadType := range []string{"Configuration", "com.apple.ManagedClient.preferences", "com.apple.security.scep", "com.apple.wifi.managed", ""} {
		if auditexport.SensitivePath(payloadType, "PayloadContent") {
			t.Errorf("PayloadContent of %q must stay visible", payloadType)
		}
	}
}

func joinKeys(set map[string]bool) string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return "(" + strings.Join(keys, ",") + ")"
}
