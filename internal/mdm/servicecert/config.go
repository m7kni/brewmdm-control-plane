// Package servicecert configures, delivers and renews SCEP and ACME service
// certificates for Mac, iPhone and iPad device channels and the macOS user
// channel: identities for Wi-Fi, VPN, S/MIME and other services, separate from
// the MDM enrolment identity.
//
// An Owner chooses built-in device SCEP or ACME, or an external CA (URL, subject and
// subjectAltName templates, key policy, the CA's issued validity and the
// renewal window), the trusted root certificates the device needs, and the
// Wi-Fi and VPN payloads that authenticate with the identity. Apple resolves a
// Wi-Fi or VPN PayloadCertificateUUID or PayloadCertificateAnchorUUID only
// inside the same profile, so a configuration is delivered as one profile in
// dependency order (trusted roots, then the identity payload, then its
// dependants) under the reserved com.brewmdm.service-cert. identifier
// namespace. Every payload is checked against the generated Apple schema for
// the actual target, so OS-version and supervision limits apply; only device
// enrolments are targets (User Enrollment is not). A configuration
// chooses the device channel or, for a Mac, the user channel of a device
// enrolment, which puts the identity in that user's keychain. Renewal is an in-place
// InstallProfile under the same PayloadIdentifier: the installed certificate
// stays as the fallback until the device replaces the profile.
//
// The challenge is sealed for external issuers or minted per delivery for
// built-in issuance. It reaches a
// device only at delivery time: the queued command body is a placeholder and
// the profile is rendered in the selecting transaction. Nothing durable, no
// response, error, audit fact or log line carries it.
package servicecert

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// ProfileIdentifierPrefix is the reserved PayloadIdentifier namespace of
// service-certificate profiles. The upload and layer routes refuse it.
const ProfileIdentifierPrefix = "com.brewmdm.service-cert."

// SupportedChannel is the default MDM channel a configuration is delivered on:
// the device channel of a Mac, iPhone or iPad device enrolment. A
// configuration may choose ChannelUser instead. User Enrollment is never a
// target.
const SupportedChannel = ChannelDevice

// Delivery channels a configuration chooses between. ChannelUser is the macOS
// user channel of a device enrolment (the user's keychain), never User
// Enrollment and never an iPhone or iPad.
const (
	ChannelDevice = "device"
	ChannelUser   = "user"
)

// keyUsageSigning is the Apple SCEP Key Usage bit for digital signature. An
// identity that authenticates to EAP-TLS Wi-Fi or certificate IKEv2 signs the
// handshake, so a network payload needs it.
const keyUsageSigning = 1

// RecoveryBoundarySoleManagementRoute names the explicit recovery boundary of
// a configuration whose Wi-Fi network is the device's only management route: a
// failed in-place renewal can leave the device without MDM contact until it is
// recovered by hand.
const RecoveryBoundarySoleManagementRoute = "sole-management-route"

// Errors never carry a configured value.
var (
	ErrInvalid     = errors.New("service certificate configuration is invalid")
	ErrNotFound    = errors.New("service certificate configuration was not found")
	ErrForbidden   = errors.New("service certificate access is forbidden")
	ErrConflict    = errors.New("service certificate delivery is already pending")
	ErrTarget      = errors.New("service certificate target is not eligible")
	ErrLimit       = errors.New("service certificate configuration limit reached")
	ErrUnavailable = errors.New("service certificate store is unavailable")
	// ErrAcknowledgementRequired refuses a save or delivery that declares or
	// leaves the sole-management-route recovery boundary without a fresh,
	// explicit acknowledgement.
	ErrAcknowledgementRequired = errors.New("service certificate recovery boundary needs acknowledgement")
	// ErrTemplateUnresolved refuses an Owner delivery to a device that does not
	// report a value the configuration's templates name. It never names the
	// value or the template.
	ErrTemplateUnresolved = errors.New("service certificate template value is not reported by the device")
	// ErrNoUserChannel refuses a user-channel delivery to a device enrolment
	// that has no current macOS user channel.
	ErrNoUserChannel = errors.New("service certificate target has no user channel")
	// ErrUserChannelAmbiguous refuses a user-channel delivery to a device
	// enrolment with more than one current user channel: the request must
	// name the user-channel enrolment.
	ErrUserChannelAmbiguous = errors.New("service certificate target has more than one user channel")
)

// SubjectAttribute is one relative distinguished name of the requested
// certificate subject. Value may contain template variables.
type SubjectAttribute struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// SubjectAltName holds at most one template per Apple SCEP SubjectAltName key.
type SubjectAltName struct {
	DNSName                   string `json:"dnsName,omitempty"`
	RFC822Name                string `json:"rfc822Name,omitempty"`
	UniformResourceIdentifier string `json:"uniformResourceIdentifier,omitempty"`
	NTPrincipalName           string `json:"ntPrincipalName,omitempty"`
}

// WiFi is the EAP-TLS network that authenticates with the identity.
// TrustedServerNames are the accepted authentication server certificate names
// (TLSTrustedServerNames); the configuration's trust anchors, when present,
// are the only roots trusted for the server (PayloadCertificateAnchorUUID).
type WiFi struct {
	SSID               string   `json:"ssid"`
	Hidden             bool     `json:"hidden"`
	AutoJoin           bool     `json:"autoJoin"`
	TrustedServerNames []string `json:"trustedServerNames,omitempty"`
}

// VPN is the IKEv2 tunnel that authenticates with the identity by certificate.
type VPN struct {
	Name             string `json:"name"`
	RemoteAddress    string `json:"remoteAddress"`
	RemoteIdentifier string `json:"remoteIdentifier"`
	LocalIdentifier  string `json:"localIdentifier"`
}

// Settings is the value-free portable document of one configuration revision.
// It never holds the challenge.
type Settings struct {
	DisplayName string `json:"displayName"`
	// BuiltIn selects the instance's service CA rather than an external CA.
	BuiltIn           bool               `json:"builtIn,omitempty"`
	IssuerOwner       string             `json:"issuerOwner,omitempty"`
	CAURL             string             `json:"caUrl"`
	Subject           []SubjectAttribute `json:"subject"`
	SubjectAltName    SubjectAltName     `json:"subjectAltName"`
	KeySize           int64              `json:"keySize"`
	KeyUsage          int64              `json:"keyUsage"`
	ValidityDays      int64              `json:"validityDays"`
	RenewalWindowDays int64              `json:"renewalWindowDays"`
	// TrustAnchors are DER-encoded, self-signed CA certificates delivered as
	// trusted root payloads in the same profile. They are public: no secret
	// is ever accepted here.
	TrustAnchors        [][]byte `json:"trustAnchors,omitempty"`
	WiFi                *WiFi    `json:"wifi,omitempty"`
	VPN                 *VPN     `json:"vpn,omitempty"`
	SoleManagementRoute bool     `json:"soleManagementRoute"`
	// Channel is ChannelDevice or ChannelUser. Empty reads as the device
	// channel, which every revision stored before the field existed used.
	Channel string `json:"channel,omitempty"`
	// Issuer is IssuerSCEP or IssuerACME. Empty reads as SCEP, which every
	// revision stored before the field existed used. For ACME, CAURL is the
	// ACME directory URL (https only), KeyUsage the requested usage flags, and
	// the write-only challenge is the ACME client identifier.
	Issuer string `json:"issuer,omitempty"`
	// ACME holds the ACME key and request options; set exactly when Issuer
	// is IssuerACME.
	ACME *ACME `json:"acme,omitempty"`
}

// Issuer protocols. The device contacts the selected issuer directly.
const (
	IssuerSCEP = "scep"
	IssuerACME = "acme"
)

// ACME key types, as Apple's ACMECertificate payload names them.
const (
	ACMEKeyTypeRSA = "RSA"
	ACMEKeyTypeEC  = "ECSECPrimeRandom"
)

// ACME is the ACMECertificate payload's key and request options. A
// hardware-bound key is generated by the device in its Secure Enclave;
// BrewMDM only sets HardwareBound and Attest in the payload (owner ruling,
// 2026-11-28) and never touches the Secure Enclave or the key itself.
type ACME struct {
	KeyType          string   `json:"keyType"`
	HardwareBound    bool     `json:"hardwareBound"`
	Attest           bool     `json:"attest"`
	ExtendedKeyUsage []string `json:"extendedKeyUsage,omitempty"`
}

// IssuerProtocol is the protocol the revision's identity is requested with.
func (settings Settings) IssuerProtocol() string {
	if settings.Issuer == "" {
		return IssuerSCEP
	}
	return settings.Issuer
}

// ecCurves are the ECSECPrimeRandom key sizes Apple admits; a hardware-bound
// key admits only 256 and 384.
var ecCurves = map[int64]bool{192: true, 256: true, 384: true, 521: true}
var hardwareCurves = map[int64]bool{256: true, 384: true}

var oidPattern = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]*))+$`)

// validACME applies Apple's ACMECertificate rules: an RSA key is a multiple
// of 8 within the limits file's bounds and never hardware-bound; an EC key
// names one of Apple's curves; a hardware-bound key is ECSECPrimeRandom 256
// or 384; attestation needs a hardware-bound key. The directory URL must be
// https.
func validACME(settings Settings, limits adminapi.ServiceCertificateLimits) bool {
	acme := settings.ACME
	if acme == nil || !strings.HasPrefix(settings.CAURL, "https://") {
		return false
	}
	switch acme.KeyType {
	case ACMEKeyTypeRSA:
		if acme.HardwareBound || settings.KeySize%8 != 0 || settings.KeySize < 0 ||
			uint64(settings.KeySize) < limits.ACMERSAKeySizeMinimum || uint64(settings.KeySize) > limits.ACMERSAKeySizeMaximum {
			return false
		}
	case ACMEKeyTypeEC:
		if !ecCurves[settings.KeySize] || acme.HardwareBound && !hardwareCurves[settings.KeySize] {
			return false
		}
	default:
		return false
	}
	if acme.Attest && !acme.HardwareBound {
		return false
	}
	if uint64(len(acme.ExtendedKeyUsage)) > limits.ExtendedKeyUsages {
		return false
	}
	seen := map[string]bool{}
	for _, oid := range acme.ExtendedKeyUsage {
		if uint64(len(oid)) > limits.ExtendedKeyUsageBytes || !oidPattern.MatchString(oid) || seen[oid] {
			return false
		}
		seen[oid] = true
	}
	return true
}

// DeliveryChannel is the channel the revision is delivered on.
func (settings Settings) DeliveryChannel() string {
	if settings.Channel == "" {
		return ChannelDevice
	}
	return settings.Channel
}

// Input is one save request. Challenge is write-only: empty keeps the
// configuration's current challenge, and a first revision requires one.
type Input struct {
	// GroupIDs publishes this revision to live group membership. An empty list
	// clears the assignment; nil saves without changing the published scope.
	GroupIDs []string
	Settings
	Challenge                    []byte
	RecoveryBoundaryAcknowledged bool
}

var (
	slugPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	variablePattern = regexp.MustCompile(`\{\{[^{}]*\}\}`)
)

// Template variables resolve from the target channel at delivery time. The
// user channel supplies the short name. Email uses the verified contact of
// the device's linked directory user when the local account matches.
const (
	VariableEnrolmentID   = "{{enrolment_id}}"
	VariableSerialNumber  = "{{serial_number}}"
	VariableHardwareUDID  = "{{hardware_udid}}"
	VariableUserShortName = "{{user_short_name}}"
	VariableUserEmail     = "{{user_email}}"
)

var templateVariables = map[string]bool{VariableEnrolmentID: true, VariableSerialNumber: true, VariableHardwareUDID: true, VariableUserShortName: true, VariableUserEmail: true}

// userVariables resolve only on the user channel.
var userVariables = map[string]bool{VariableUserShortName: true, VariableUserEmail: true}

func templateNamesUser(template string) bool {
	for _, match := range variablePattern.FindAllString(template, -1) {
		if userVariables[match] {
			return true
		}
	}
	return false
}

// usesUserVariable reports whether any template of settings names a user
// variable.
func usesUserVariable(settings Settings) bool {
	return settingsUseTemplate(settings, templateNamesUser)
}

func settingsUseTemplate(settings Settings, matches func(string) bool) bool {
	templates := []string{settings.SubjectAltName.DNSName, settings.SubjectAltName.RFC822Name, settings.SubjectAltName.UniformResourceIdentifier, settings.SubjectAltName.NTPrincipalName}
	for _, attribute := range settings.Subject {
		templates = append(templates, attribute.Value)
	}
	if settings.VPN != nil {
		templates = append(templates, settings.VPN.LocalIdentifier)
	}
	for _, template := range templates {
		if matches(template) {
			return true
		}
	}
	return false
}

// subjectTypes is the closed set of subject attribute types the profile may
// request. The CA decides what it issues; it must reject what it does not allow.
var subjectTypes = map[string]bool{"CN": true, "O": true, "OU": true, "C": true, "ST": true, "L": true}

// ValidSlug reports whether a configuration slug is well formed.
func ValidSlug(slug string, limits adminapi.ServiceCertificateLimits) bool {
	return slugPattern.MatchString(slug) && uint64(len(slug)) <= limits.SlugBytes
}

func boundedText(value string, maximum uint64) bool {
	if value == "" || uint64(len(value)) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// validTemplate admits literal text and only the closed template variables.
func validTemplate(value string, maximum uint64) bool {
	if !boundedText(value, maximum) {
		return false
	}
	for _, match := range variablePattern.FindAllString(value, -1) {
		if !templateVariables[match] {
			return false
		}
	}
	stripped := variablePattern.ReplaceAllString(value, "")
	return !strings.ContainsAny(stripped, "{}")
}

func validLiteral(value string, maximum uint64) bool {
	return boundedText(value, maximum) && !strings.ContainsAny(value, "{}")
}

// validCAURL refuses credentials in the URL, a query or fragment, any scheme
// other than http(s), and anything that points at this instance or at the MDM
// enrolment SCEP route: the service issuer is never the enrolment issuer.
func validCAURL(raw string, limits adminapi.ServiceCertificateLimits, instanceOrigin string) bool {
	if !boundedText(raw, limits.CAURLBytes) || strings.ContainsAny(raw, " {}") {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Opaque != "" {
		return false
	}
	if strings.Contains(strings.ToLower(parsed.EscapedPath()), "/mdm/v1/scep") {
		return false
	}
	if instance, err := url.Parse(instanceOrigin); err == nil && instance.Hostname() != "" && strings.EqualFold(instance.Hostname(), parsed.Hostname()) {
		return false
	}
	host := parsed.Hostname()
	if host == "" || net.ParseIP(strings.Trim(host, "[]")) == nil && !hostnamePattern.MatchString(host) {
		return false
	}
	return true
}

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// Validate checks a settings document against the limits file. It does not
// contact the CA. The returned error never names a value.
func Validate(settings Settings, limits adminapi.ServiceCertificateLimits, instanceOrigin string) error {
	if !validLiteral(settings.DisplayName, limits.DisplayNameBytes) || !validLiteral(settings.IssuerOwner, limits.DisplayNameBytes) ||
		!settings.BuiltIn && !validCAURL(settings.CAURL, limits, instanceOrigin) {
		return ErrInvalid
	}
	if settings.BuiltIn && (settings.DeliveryChannel() != ChannelDevice || !strings.HasSuffix(settings.CAURL, settings.builtInPath())) {
		return ErrInvalid
	}
	if len(settings.Subject) == 0 || uint64(len(settings.Subject)) > limits.SubjectAttributes {
		return ErrInvalid
	}
	for _, attribute := range settings.Subject {
		if !subjectTypes[attribute.Type] || !validTemplate(attribute.Value, limits.TemplateBytes) {
			return ErrInvalid
		}
	}
	alt := settings.SubjectAltName
	names := 0
	for _, value := range []string{alt.DNSName, alt.RFC822Name, alt.UniformResourceIdentifier, alt.NTPrincipalName} {
		if value == "" {
			continue
		}
		names++
		if !validTemplate(value, limits.TemplateBytes) {
			return ErrInvalid
		}
	}
	if uint64(names) > limits.SubjectAltNames {
		return ErrInvalid
	}
	switch settings.Issuer {
	case "", IssuerSCEP:
		if settings.ACME != nil || settings.KeySize != 2048 && settings.KeySize != 4096 {
			return ErrInvalid
		}
	case IssuerACME:
		if !validACME(settings, limits) || settings.BuiltIn && (!settings.ACME.Attest || settings.KeyUsage != keyUsageSigning || len(settings.ACME.ExtendedKeyUsage) != 0) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if settings.KeyUsage != 1 && settings.KeyUsage != 4 && settings.KeyUsage != 5 {
		return ErrInvalid
	}
	// The intended use must match the key: an encryption-only identity cannot
	// authenticate the Wi-Fi or VPN that would use it.
	if (settings.WiFi != nil || settings.VPN != nil) && settings.KeyUsage&keyUsageSigning == 0 {
		return ErrInvalid
	}
	if settings.ValidityDays < 1 || uint64(settings.ValidityDays) > limits.ValidityDaysMaximum ||
		settings.RenewalWindowDays < 1 || uint64(settings.RenewalWindowDays) < limits.RenewalWindowDaysMinimum ||
		uint64(settings.RenewalWindowDays) > limits.RenewalWindowDaysMaximum || settings.RenewalWindowDays >= settings.ValidityDays {
		return ErrInvalid
	}
	if !validTrustAnchors(settings.TrustAnchors, limits) {
		return ErrInvalid
	}
	if wifi := settings.WiFi; wifi != nil && (!validLiteral(wifi.SSID, limits.SSIDBytes) || !validServerNames(wifi.TrustedServerNames, limits)) {
		return ErrInvalid
	}
	if vpn := settings.VPN; vpn != nil {
		if !validLiteral(vpn.Name, limits.VPNFieldBytes) || !validLiteral(vpn.RemoteAddress, limits.VPNFieldBytes) ||
			!validLiteral(vpn.RemoteIdentifier, limits.VPNFieldBytes) || !validTemplate(vpn.LocalIdentifier, limits.VPNFieldBytes) {
			return ErrInvalid
		}
	}
	// The recovery boundary is about the Wi-Fi network carrying management.
	if settings.SoleManagementRoute && settings.WiFi == nil {
		return ErrInvalid
	}
	switch settings.Channel {
	case "", ChannelDevice:
		// A device channel has no user: a user variable could never resolve.
		if usesUserVariable(settings) {
			return ErrInvalid
		}
	case ChannelUser:
		// A Wi-Fi network that carries management must not depend on a user
		// being logged in.
		if settings.SoleManagementRoute {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// serverNamePattern admits DNS-style names with Apple's wildcard character in
// any label.
var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9*]([A-Za-z0-9*-]{0,61}[A-Za-z0-9*])?(\.[A-Za-z0-9*]([A-Za-z0-9*-]{0,61}[A-Za-z0-9*])?)*$`)

func validServerNames(names []string, limits adminapi.ServiceCertificateLimits) bool {
	if uint64(len(names)) > limits.TrustedServerNames {
		return false
	}
	seen := map[string]bool{}
	for _, name := range names {
		folded := strings.ToLower(name)
		if !boundedText(name, limits.TrustedServerNameBytes) || !serverNamePattern.MatchString(name) || seen[folded] {
			return false
		}
		seen[folded] = true
	}
	return true
}

// validTrustAnchors admits only distinct, self-signed CA certificates whose
// DER encoding is exactly one certificate. A private key, a PKCS#12 bundle, a
// leaf, an intermediate or a root without basic constraints is refused, so
// nothing secret or misleading can be delivered as a trusted root. The
// self-signature is checked with CheckSignature, which still admits the SHA-1
// signatures long-lived enterprise roots carry and refuses MD5.
func validTrustAnchors(anchors [][]byte, limits adminapi.ServiceCertificateLimits) bool {
	if uint64(len(anchors)) > limits.TrustAnchors {
		return false
	}
	seen := map[[sha256.Size]byte]bool{}
	for _, der := range anchors {
		if len(der) == 0 || uint64(len(der)) > limits.TrustAnchorBytes {
			return false
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil || !certificate.BasicConstraintsValid || !certificate.IsCA ||
			certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
			!bytes.Equal(certificate.RawSubject, certificate.RawIssuer) ||
			certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil {
			return false
		}
		digest := sha256.Sum256(der)
		if seen[digest] {
			return false
		}
		seen[digest] = true
	}
	return true
}

// LeavesRecoveryBoundary reports whether next moves away from a previous
// revision that declared its Wi-Fi the device's only management route: it
// drops the Wi-Fi, changes the SSID, clears the declaration or narrows the
// server trust on that network. Delivering such a change can cut the device's
// only route to MDM.
func LeavesRecoveryBoundary(previous *Settings, next Settings) bool {
	if previous == nil || !previous.SoleManagementRoute {
		return false
	}
	if next.WiFi == nil || previous.WiFi == nil || next.WiFi.SSID != previous.WiFi.SSID || !next.SoleManagementRoute {
		return true
	}
	return narrows(previous.TrustAnchors, next.TrustAnchors, bytes.Equal) ||
		narrows(previous.WiFi.TrustedServerNames, next.WiFi.TrustedServerNames, strings.EqualFold)
}

// narrows reports whether moving from previous to next can refuse a server
// that previous accepted: trust is pinned where there was none, or an entry
// previous trusted is gone. Adding an entry to a non-empty set only widens it,
// which is the staged first step of replacing a trust anchor or server name.
func narrows[T any](previous, next []T, equal func(T, T) bool) bool {
	if len(previous) == 0 {
		return len(next) > 0
	}
	for _, kept := range previous {
		found := false
		for _, candidate := range next {
			if equal(kept, candidate) {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// AcknowledgementRequired reports whether saving next over previous needs a
// fresh, explicit acknowledgement of the recovery boundary: next declares it,
// or next leaves a boundary previous declared.
func AcknowledgementRequired(previous *Settings, next Settings) bool {
	return next.SoleManagementRoute || LeavesRecoveryBoundary(previous, next)
}

// ValidateInput checks a save request against the configuration's previous
// revision (nil for a first revision): its settings, the write-only challenge
// and the explicit acknowledgement of the recovery boundary.
func ValidateInput(input Input, previous *Settings, limits adminapi.ServiceCertificateLimits, instanceOrigin string) error {
	if err := Validate(input.Settings, limits, instanceOrigin); err != nil {
		return err
	}
	if input.BuiltIn && len(input.Challenge) != 0 || !input.BuiltIn && (previous == nil || previous.BuiltIn) && len(input.Challenge) == 0 {
		return ErrInvalid
	}
	if len(input.Challenge) > 0 && (uint64(len(input.Challenge)) > limits.ChallengeBytes || !boundedText(string(input.Challenge), limits.ChallengeBytes)) {
		return ErrInvalid
	}
	// The ACME client identifier is a template resolved per device, so it
	// names only the closed variables, and the user variables only on the
	// user channel.
	if len(input.Challenge) > 0 && input.IssuerProtocol() == IssuerACME {
		if !validTemplate(string(input.Challenge), limits.ChallengeBytes) || input.DeliveryChannel() != ChannelUser && templateNamesUser(string(input.Challenge)) {
			return ErrInvalid
		}
	}
	// The SCEP challenge and the ACME client identifier are different
	// secrets: a revision that changes the protocol brings a new one.
	if !input.BuiltIn && previous != nil && previous.IssuerProtocol() != input.IssuerProtocol() && len(input.Challenge) == 0 {
		return ErrInvalid
	}
	if AcknowledgementRequired(previous, input.Settings) && !input.RecoveryBoundaryAcknowledged {
		return ErrAcknowledgementRequired
	}
	return nil
}

// RecoveryBoundary is the named boundary a configuration declares, or "".
func (settings Settings) RecoveryBoundary() string {
	if settings.SoleManagementRoute {
		return RecoveryBoundarySoleManagementRoute
	}
	return ""
}
