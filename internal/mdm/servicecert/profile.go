package servicecert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Payload types, in dependency order inside one profile: the trusted roots
// first (the device may need them to reach the CA and to trust the network's
// server), then the identity, then every payload that references them by
// PayloadCertificateUUID or PayloadCertificateAnchorUUID.
const (
	PayloadTypeRoot = "com.apple.security.root"
	PayloadTypeSCEP = "com.apple.security.scep"
	PayloadTypeACME = "com.apple.security.acme"
	PayloadTypeWiFi = "com.apple.wifi.managed"
	PayloadTypeVPN  = "com.apple.vpn.managed"
)

// eapTLS is the EAP type number of EAP-TLS.
const eapTLS = 13

// DeviceFacts are the target channel values template variables read. The
// user values are set only for a user-channel target: the user's short name
// and, when the user record has one, its email address.
type DeviceFacts struct {
	EnrolmentID   string
	SerialNumber  string
	HardwareUDID  string
	UserShortName string
	UserEmail     string
}

// RenderInput is everything one delivery's profile is built from.
type RenderInput struct {
	Slug       string
	Settings   Settings
	Challenge  []byte
	Device     DeviceFacts
	DeliveryID uuid.UUID
	Target     schema.Target
}

var errRender = errors.New("service certificate profile cannot be rendered")

// errUnresolvedTemplate is a render refusal because the device does not report
// a value a template names (its serial number or hardware UDID).
var errUnresolvedTemplate = fmt.Errorf("%w: a template value is not reported by the device", errRender)

// payloadUUID is deterministic per delivery and role, so a renewal (a new
// delivery) always carries fresh payload UUIDs under the same identifiers.
func payloadUUID(delivery uuid.UUID, role string) string {
	return uuid.NewSHA1(delivery, []byte("brewmdm.service-cert/"+role)).String()
}

// ProfileIdentifier is the stable PayloadIdentifier of a configuration. Every
// delivery and renewal of the configuration uses it, so a renewal replaces the
// installed profile in place rather than adding a second one.
func ProfileIdentifier(slug string) string { return ProfileIdentifierPrefix + slug }

func expand(template string, device DeviceFacts) (string, bool) {
	ok := true
	value := variablePattern.ReplaceAllStringFunc(template, func(variable string) string {
		var resolved string
		switch variable {
		case VariableEnrolmentID:
			resolved = device.EnrolmentID
		case VariableSerialNumber:
			resolved = device.SerialNumber
		case VariableHardwareUDID:
			resolved = device.HardwareUDID
		case VariableUserShortName:
			resolved = device.UserShortName
		case VariableUserEmail:
			resolved = device.UserEmail
		}
		if resolved == "" {
			ok = false
		}
		return resolved
	})
	return value, ok && !strings.Contains(value, "{{")
}

func optionalExpanded(template string, device DeviceFacts) (*string, bool) {
	if template == "" {
		return nil, true
	}
	value, ok := expand(template, device)
	return &value, ok
}

// RenderProfile builds the profile from the generated Apple types and checks
// every payload against the generated schema for the target. The challenge is
// placed only in the returned bytes; the caller must not store them.
func RenderProfile(in RenderInput) ([]byte, error) {
	if !slugPattern.MatchString(in.Slug) || in.DeliveryID == uuid.Nil || len(in.Challenge) == 0 {
		return nil, errRender
	}
	device := in.Device
	identifier := ProfileIdentifier(in.Slug)
	scepUUID := payloadUUID(in.DeliveryID, "scep")

	subject := make([][][]string, 0, len(in.Settings.Subject))
	for _, attribute := range in.Settings.Subject {
		value, ok := expand(attribute.Value, device)
		if !ok {
			return nil, errUnresolvedTemplate
		}
		subject = append(subject, [][]string{{attribute.Type, value}})
	}
	alt := &schema.ProfileComAppleSecurityScepPayloadContentSubjectAltName{}
	var ok bool
	if alt.DNSName, ok = optionalExpanded(in.Settings.SubjectAltName.DNSName, device); !ok {
		return nil, errUnresolvedTemplate
	}
	if alt.Rfc822Name, ok = optionalExpanded(in.Settings.SubjectAltName.RFC822Name, device); !ok {
		return nil, errUnresolvedTemplate
	}
	if alt.UniformResourceIdentifier, ok = optionalExpanded(in.Settings.SubjectAltName.UniformResourceIdentifier, device); !ok {
		return nil, errUnresolvedTemplate
	}
	if alt.NtPrincipalName, ok = optionalExpanded(in.Settings.SubjectAltName.NTPrincipalName, device); !ok {
		return nil, errUnresolvedTemplate
	}
	if *alt == (schema.ProfileComAppleSecurityScepPayloadContentSubjectAltName{}) {
		alt = nil
	}
	identity, err := identityPayload(in, subject, alt, device)
	if err != nil {
		return nil, err
	}
	payloads := make([]renderedPayload, 0, len(in.Settings.TrustAnchors)+3)
	anchorUUIDs := make([]string, 0, len(in.Settings.TrustAnchors))
	for index, der := range in.Settings.TrustAnchors {
		// A trusted root's PayloadContent is plist data, so it is built
		// directly rather than through the JSON wire names.
		role := "anchor-" + strconv.Itoa(index+1)
		anchorUUIDs = append(anchorUUIDs, payloadUUID(in.DeliveryID, role))
		payloads = append(payloads, renderedPayload{payloadType: PayloadTypeRoot, role: role, raw: map[string]any{"PayloadContent": slices.Clone(der)}})
	}
	payloads = append(payloads, identity)
	if wifi := in.Settings.WiFi; wifi != nil {
		ssid, hidden, autoJoin, encryption := wifi.SSID, wifi.Hidden, wifi.AutoJoin, "WPA2"
		eap := &schema.ProfileComAppleWifiManagedEAPClientConfiguration{AcceptEAPTypes: []int64{eapTLS}, TLSTrustedServerNames: slices.Clone(wifi.TrustedServerNames)}
		if len(anchorUUIDs) > 0 {
			eap.PayloadCertificateAnchorUUID = slices.Clone(anchorUUIDs)
		}
		payloads = append(payloads, renderedPayload{payloadType: PayloadTypeWiFi, role: "wifi", body: schema.ProfileComAppleWifiManaged{
			SSIDSTR: &ssid, HIDDENNETWORK: &hidden, AutoJoin: &autoJoin, EncryptionType: &encryption, PayloadCertificateUUID: &scepUUID,
			EAPClientConfiguration: eap,
		}})
	}
	if vpn := in.Settings.VPN; vpn != nil {
		local, ok := expand(vpn.LocalIdentifier, device)
		if !ok {
			return nil, errUnresolvedTemplate
		}
		payloads = append(payloads, renderedPayload{payloadType: PayloadTypeVPN, role: "vpn", body: schema.ProfileComAppleVpnManaged{
			VPNType: "IKEv2", UserDefinedName: vpn.Name, IKEv2: &schema.ProfileComAppleVpnManagedIKEv2{
				RemoteAddress: vpn.RemoteAddress, RemoteIdentifier: vpn.RemoteIdentifier, LocalIdentifier: local,
				AuthenticationMethod: "Certificate", PayloadCertificateUUID: &scepUUID,
			},
		}})
	}

	content := make([]any, 0, len(payloads))
	for _, payload := range payloads {
		body := payload.raw
		if body == nil {
			var err error
			if body, err = plistMap(payload.body); err != nil {
				return nil, errRender
			}
		}
		if err := schema.ValidateRawProfileKeys(payload.payloadType, keyPaths(body, nil), in.Target); err != nil {
			return nil, errRender
		}
		body["PayloadType"] = payload.payloadType
		body["PayloadIdentifier"] = identifier + "." + payload.role
		body["PayloadUUID"] = payloadUUID(in.DeliveryID, payload.role)
		body["PayloadVersion"] = int64(1)
		body["PayloadDisplayName"] = in.Settings.DisplayName
		content = append(content, body)
	}
	profile := map[string]any{
		"PayloadType":        "Configuration",
		"PayloadIdentifier":  identifier,
		"PayloadUUID":        payloadUUID(in.DeliveryID, "profile"),
		"PayloadVersion":     int64(1),
		"PayloadDisplayName": in.Settings.DisplayName,
		"PayloadContent":     content,
	}
	if in.Target.Platform == "macos" {
		// PayloadScope is a macOS profile key; iOS and iPadOS install every
		// device-channel profile at device scope. A user-channel profile
		// installs into the user's keychain.
		profile["PayloadScope"] = "System"
		if in.Target.Channel == ChannelUser {
			profile["PayloadScope"] = "User"
		}
	}
	return plist.MarshalIndent(profile, "\t")
}

// identityPayload is the payload that requests the identity: SCEP, or ACME
// with the client identifier resolved for the device. Both keep the role
// "scep" so the Wi-Fi and VPN reference one identity UUID whatever the
// protocol. An ACME key on macOS is never extractable and not open to every
// app; iOS and iPadOS have neither key.
func identityPayload(in RenderInput, subject [][][]string, alt *schema.ProfileComAppleSecurityScepPayloadContentSubjectAltName, device DeviceFacts) (renderedPayload, error) {
	notExtractable, noAllApps := false, false
	if in.Settings.IssuerProtocol() != IssuerACME {
		challenge, keyType := string(in.Challenge), "RSA"
		return renderedPayload{payloadType: PayloadTypeSCEP, role: "scep", body: schema.ProfileComAppleSecurityScep{PayloadContent: schema.ProfileComAppleSecurityScepPayloadContent{
			URL: in.Settings.CAURL, Subject: subject, Challenge: &challenge, Keysize: &in.Settings.KeySize, KeyType: &keyType,
			KeyUsage: &in.Settings.KeyUsage, SubjectAltName: alt, KeyIsExtractable: &notExtractable, AllowAllAppsAccess: &noAllApps,
		}}}, nil
	}
	options := in.Settings.ACME
	if options == nil {
		return renderedPayload{}, errRender
	}
	// Apple: macOS 14 is the first that accepts a hardware-bound or attested
	// key; earlier macOS needs both false.
	if in.Target.Platform == "macos" && (options.HardwareBound || options.Attest) && !atLeast(in.Target.OSVersion, 14) {
		return renderedPayload{}, errRender
	}
	clientIdentifier, ok := expand(string(in.Challenge), device)
	if !ok {
		return renderedPayload{}, errUnresolvedTemplate
	}
	acme := schema.ProfileComAppleSecurityAcme{
		DirectoryURL: in.Settings.CAURL, ClientIdentifier: clientIdentifier, KeySize: in.Settings.KeySize, KeyType: options.KeyType,
		HardwareBound: options.HardwareBound, Subject: subject, UsageFlags: &in.Settings.KeyUsage, ExtendedKeyUsage: slices.Clone(options.ExtendedKeyUsage),
	}
	attest := options.Attest
	acme.Attest = &attest
	if alt != nil {
		acme.SubjectAltName = &schema.ProfileComAppleSecurityAcmeSubjectAltName{Rfc822Name: alt.Rfc822Name, DNSName: alt.DNSName, UniformResourceIdentifier: alt.UniformResourceIdentifier, NtPrincipalName: alt.NtPrincipalName}
	}
	if in.Target.Platform == "macos" {
		acme.KeyIsExtractable, acme.AllowAllAppsAccess = &notExtractable, &noAllApps
	}
	return renderedPayload{payloadType: PayloadTypeACME, role: "scep", body: acme}, nil
}

// atLeast reports whether a dotted OS version's major number is at least
// major. An unreadable version is not.
func atLeast(version string, major int) bool {
	head, _, _ := strings.Cut(version, ".")
	value, err := strconv.Atoi(head)
	return err == nil && value >= major
}

// renderedPayload is one payload body: a generated type (body) or, where a
// value is plist data, a dictionary built directly (raw).
type renderedPayload struct {
	payloadType, role string
	body              any
	raw               map[string]any
}

// plistMap turns a generated type into a plist dictionary through its JSON
// wire names, keeping integers integers.
func plistMap(value any) (map[string]any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded map[string]any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	converted, err := integers(decoded)
	if err != nil {
		return nil, err
	}
	return converted.(map[string]any), nil
}

func integers(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			converted, err := integers(child)
			if err != nil {
				return nil, err
			}
			typed[key] = converted
		}
		return typed, nil
	case []any:
		for index, child := range typed {
			converted, err := integers(child)
			if err != nil {
				return nil, err
			}
			typed[index] = converted
		}
		return typed, nil
	case json.Number:
		return typed.Int64()
	default:
		return value, nil
	}
}

// keyPaths lists dictionary key paths the way the raw-profile validator does:
// array items share their parent's path.
func keyPaths(value any, prefix []string) [][]string {
	var paths [][]string
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := append(slices.Clone(prefix), key)
			paths = append(paths, path)
			paths = append(paths, keyPaths(typed[key], path)...)
		}
	case []any:
		for _, child := range typed {
			paths = append(paths, keyPaths(child, prefix)...)
		}
	}
	return paths
}

// MacDeviceTarget is the validation target for a macOS device channel used
// when no enrolled target is at hand (saving a configuration).
func MacDeviceTarget(osVersion string) schema.Target {
	if strings.TrimSpace(osVersion) == "" {
		osVersion = "14.0"
	}
	return schema.Target{OS: "macOS", OSVersion: osVersion, Channel: "device", Enrollment: "device", Scope: "system", Platform: "macos", ModelFamily: "Mac"}
}

// IOSDeviceTarget is the validation target for an unsupervised iPhone device
// channel used when no enrolled target is at hand. Supervision is stated as
// known-absent, so a supervised-only payload or key is refused at save rather
// than assumed.
func IOSDeviceTarget(osVersion string) schema.Target {
	if strings.TrimSpace(osVersion) == "" {
		osVersion = "17.0"
	}
	return schema.Target{OS: "iOS", OSVersion: osVersion, Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
}

// MacUserTarget is the validation target for the macOS user channel of a
// device enrolment used when no enrolled target is at hand.
func MacUserTarget(osVersion string) schema.Target {
	target := MacDeviceTarget(osVersion)
	target.Channel, target.Scope = ChannelUser, "user"
	return target
}

// SaveTargets are the device channels every saved device-channel
// configuration must render for: a Mac and an unsupervised iPhone. A delivery
// re-checks the payloads against the actual target, where its OS version and
// supervision apply.
func SaveTargets() []schema.Target { return []schema.Target{MacDeviceTarget(""), IOSDeviceTarget("")} }

// SaveTargetsFor are the targets a configuration must render for on its
// channel: the device channels of a Mac and an iPhone, or the macOS user
// channel, the only user channel a configuration delivers to.
func SaveTargetsFor(settings Settings) []schema.Target {
	if settings.DeliveryChannel() == ChannelUser {
		return []schema.Target{MacUserTarget("")}
	}
	return SaveTargets()
}
