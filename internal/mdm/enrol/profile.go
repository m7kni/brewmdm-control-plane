package enrol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" // #nosec G502 -- triple DES is emitted only towards an operator CA that advertises no AES (RFC 8894 section 3.5.2).
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

const (
	checkInPath = "/mdm/v1/checkin"
	connectPath = "/mdm/v1/connect"
	scepPath    = "/mdm/v1/scep"

	// ProfileIdentifier is the top-level PayloadIdentifier in profiles issued
	// by the serving BrewMDM instance. It is not the nested MDM payload ID.
	ProfileIdentifier = "app.brewmdm.enrollment"

	// AccessRights is the full v1 command and query set. Ordinary issuance passes
	// it explicitly; narrower diagnostic profiles require re-enrolment before a
	// later capability can be used.
	AccessRights = 8191
)

// ProfileIssuance is the indivisible challenge and rights reservation used by
// profile generation. Its fields stay opaque so callers cannot generate a mask
// different from the one persisted for this challenge.
type ProfileIssuance struct {
	acme                bool
	challenge           string
	accessRights        int
	fixedUserEnrollment bool
	// caChallenge is set when the identity comes from an external SCEP issuer:
	// the operator CA's static challenge, which the SCEP payload carries while
	// the one-time token moves to the subject.
	caChallenge string
}

var errInvalidConfig = errors.New("invalid MDM enrolment configuration")

// Config holds the immutable data for one profile. It has no defaults: in
// particular, Topic must come from the live push certificate at composition,
// and Variant must name a cell of the mode matrix.
type Config struct {
	Variant         Variant
	CheckInURL      *url.URL
	ServerURL       *url.URL
	SCEPURL         *url.URL
	PushCertificate *x509.Certificate
	// SigningChain is the public instance signing authority, signer first and
	// trust anchor last. ADEIssuer requires and freezes it before any resources
	// are held; Generate alone does not confer verified-output authority.
	SigningChain []*x509.Certificate
	Issuance     ProfileIssuance
	Identifier   string
	// Organization is shown to the device's user as the organisation that
	// provided the profile (PayloadOrganization). Empty leaves the key out.
	Organization string
	ProfileUUID  string
	MDMUUID      string
	SCEPUUID     string
	// AssignedManagedAppleID is required for account-driven variants and
	// refused for every other variant.
	AssignedManagedAppleID string
	// RequiredAppIDForMDM is an optional App Store ID, account-driven only.
	RequiredAppIDForMDM int
}

// ProfileSigner signs the complete plist bytes. Composition supplies the signer
// from instance custody, independently of the vendor signing service.
type ProfileSigner interface {
	Sign(context.Context, []byte) ([]byte, error)
}

// Profile retains the unsigned plist for inspection and the signer-produced
// mobileconfig bytes for delivery.
type Profile struct {
	Payload []byte
	Signed  []byte
}

// Generate creates one signed enrolment profile.
func Generate(ctx context.Context, config Config, signer ProfileSigner) (Profile, error) {
	topic, err := config.validate()
	if err != nil {
		return Profile{}, err
	}
	if signer == nil {
		return Profile{}, fmt.Errorf("%w: profile signer is required", errInvalidConfig)
	}
	mdm := mdmPayloadEntries(config, topic)
	if err := validateMDMPayload(config.Variant, mdm); err != nil {
		return Profile{}, err
	}
	payload, err := marshalPlist(profileDictionary(config, mdm))
	if err != nil {
		return Profile{}, err
	}
	signed, err := signer.Sign(ctx, payload)
	if err != nil {
		clear(payload)
		clear(signed)
		return Profile{}, fmt.Errorf("sign enrolment profile: %w", err)
	}
	if len(signed) == 0 {
		clear(payload)
		return Profile{}, fmt.Errorf("%w: profile signer returned no bytes", errInvalidConfig)
	}
	return Profile{Payload: payload, Signed: signed}, nil
}

var subjectUserID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}

func (config Config) validate() (string, error) {
	if !config.Variant.valid() || (config.Issuance.acme && config.Variant.Mode == ModeBYOD) {
		return "", fmt.Errorf("%w: enrolment variant is required", errInvalidConfig)
	}
	topic, err := topicFromPushCertificate(config.PushCertificate)
	if err != nil {
		return "", err
	}
	if config.Identifier == "" || config.ProfileUUID == "" || config.MDMUUID == "" || config.SCEPUUID == "" || config.Issuance.challenge == "" {
		return "", fmt.Errorf("%w: payload identifiers, UUIDs, and SCEP challenge are required", errInvalidConfig)
	}
	if config.Issuance.fixedUserEnrollment != (config.Variant.Mode == ModeBYOD) ||
		(config.Issuance.fixedUserEnrollment && config.Issuance.accessRights != 0) ||
		(!config.Issuance.fixedUserEnrollment && validAccessRights(config.Issuance.accessRights) != nil) {
		return "", fmt.Errorf("%w: profile mode and reserved rights disagree", errInvalidConfig)
	}
	for name, endpoint := range map[string]struct {
		url  *url.URL
		path string
	}{
		"check-in": {config.CheckInURL, checkInPath},
		"server":   {config.ServerURL, connectPath},
		"SCEP":     {config.SCEPURL, scepPath},
	} {
		if endpoint.url == nil || endpoint.url.Scheme != "https" || endpoint.url.Host == "" || endpoint.url.User != nil || endpoint.url.Path != endpoint.path || endpoint.url.RawQuery != "" || endpoint.url.Fragment != "" {
			return "", fmt.Errorf("%w: %s URL must be HTTPS at %s", errInvalidConfig, name, endpoint.path)
		}
	}
	if config.CheckInURL.Host != config.ServerURL.Host || config.ServerURL.Host != config.SCEPURL.Host {
		return "", fmt.Errorf("%w: enrolment URLs must share one host", errInvalidConfig)
	}
	return topic, nil
}

func topicFromPushCertificate(certificate *x509.Certificate) (string, error) {
	if certificate == nil {
		return "", fmt.Errorf("%w: push certificate is required", errInvalidConfig)
	}
	for _, attribute := range certificate.Subject.Names {
		if attribute.Type.Equal(subjectUserID) {
			topic, ok := attribute.Value.(string)
			if ok && strings.HasPrefix(topic, "com.apple.mgmt.") {
				return topic, nil
			}
		}
	}
	return "", fmt.Errorf("%w: push certificate has no valid topic", errInvalidConfig)
}

type plistEntry struct {
	key   string
	value plistValue
}

type plistValue struct {
	stringValue *string
	integer     *int
	boolean     *bool
	array       []plistValue
	dictionary  []plistEntry
}

func stringValue(value string) plistValue              { return plistValue{stringValue: &value} }
func integerValue(value int) plistValue                { return plistValue{integer: &value} }
func booleanValue(value bool) plistValue               { return plistValue{boolean: &value} }
func arrayValue(values ...plistValue) plistValue       { return plistValue{array: values} }
func dictionaryValue(entries ...plistEntry) plistValue { return plistValue{dictionary: entries} }
func entry(key string, value plistValue) plistEntry    { return plistEntry{key: key, value: value} }

func profileDictionary(config Config, mdm []plistEntry) plistValue {
	entries := []plistEntry{
		entry("PayloadType", stringValue("Configuration")),
		entry("PayloadVersion", integerValue(1)),
		entry("PayloadIdentifier", stringValue(config.Identifier)),
		entry("PayloadUUID", stringValue(config.ProfileUUID)),
		entry("PayloadDisplayName", stringValue("BrewMDM Enrolment")),
	}
	if config.Organization != "" {
		entries = append(entries, entry("PayloadOrganization", stringValue(config.Organization)))
	}
	return dictionaryValue(append(entries,
		entry("PayloadContent", arrayValue(
			identityPayload(config),
			dictionaryValue(mdm...),
		)),
	)...)
}

// mdmPayloadEntries composes the com.apple.mdm payload for config.Variant.
// The mode matrix decides AccessRights, EnrollmentMode, the account-driven
// keys and ServerCapabilities; validateMDMPayload checks the result.
func mdmPayloadEntries(config Config, topic string) []plistEntry {
	variant := config.Variant
	entries := []plistEntry{
		entry("PayloadType", stringValue("com.apple.mdm")),
		entry("PayloadVersion", integerValue(1)),
		entry("PayloadIdentifier", stringValue(config.Identifier+".mdm")),
		entry("PayloadUUID", stringValue(config.MDMUUID)),
		entry("PayloadDisplayName", stringValue("BrewMDM Management")),
	}
	if variant.Mode != ModeBYOD {
		entries = append(entries, entry("AccessRights", integerValue(config.Issuance.accessRights)))
	}
	if mode := variant.enrollmentMode(); mode != "" {
		entries = append(entries, entry("EnrollmentMode", stringValue(mode)))
	}
	if config.AssignedManagedAppleID != "" {
		entries = append(entries, entry("AssignedManagedAppleID", stringValue(config.AssignedManagedAppleID)))
	}
	if config.RequiredAppIDForMDM != 0 {
		entries = append(entries, entry("RequiredAppIDForMDM", integerValue(config.RequiredAppIDForMDM)))
	}
	entries = append(entries,
		entry("CheckInURL", stringValue(config.CheckInURL.String())),
		entry("ServerURL", stringValue(config.ServerURL.String())),
		entry("Topic", stringValue(topic)),
		entry("SignMessage", booleanValue(true)),
		entry("CheckOutWhenRemoved", booleanValue(true)),
		entry("IdentityCertificateUUID", stringValue(config.SCEPUUID)),
	)
	if capabilities := variant.serverCapabilities(); len(capabilities) > 0 {
		items := make([]plistValue, 0, len(capabilities))
		for _, capability := range capabilities {
			items = append(items, stringValue(capability))
		}
		entries = append(entries, entry("ServerCapabilities", arrayValue(items...)))
	}
	return entries
}

func marshalPlist(value plistValue) ([]byte, error) {
	var output bytes.Buffer
	output.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	output.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	encoder := xml.NewEncoder(&output)
	if err := encoder.EncodeToken(xml.StartElement{Name: xml.Name{Local: "plist"}, Attr: []xml.Attr{{Name: xml.Name{Local: "version"}, Value: "1.0"}}}); err != nil {
		return nil, err
	}
	if err := encodePlistValue(encoder, value); err != nil {
		return nil, err
	}
	if err := encoder.EncodeToken(xml.EndElement{Name: xml.Name{Local: "plist"}}); err != nil {
		return nil, err
	}
	if err := encoder.Flush(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func encodePlistValue(encoder *xml.Encoder, value plistValue) error {
	if value.stringValue != nil {
		return encoder.EncodeElement(*value.stringValue, xml.StartElement{Name: xml.Name{Local: "string"}})
	}
	if value.integer != nil {
		return encoder.EncodeElement(fmt.Sprint(*value.integer), xml.StartElement{Name: xml.Name{Local: "integer"}})
	}
	if value.boolean != nil {
		name := "false"
		if *value.boolean {
			name = "true"
		}
		start := xml.StartElement{Name: xml.Name{Local: name}}
		if err := encoder.EncodeToken(start); err != nil {
			return err
		}
		return encoder.EncodeToken(xml.EndElement{Name: start.Name})
	}
	if value.array != nil {
		if err := encoder.EncodeToken(xml.StartElement{Name: xml.Name{Local: "array"}}); err != nil {
			return err
		}
		for _, child := range value.array {
			if err := encodePlistValue(encoder, child); err != nil {
				return err
			}
		}
		return encoder.EncodeToken(xml.EndElement{Name: xml.Name{Local: "array"}})
	}
	if value.dictionary != nil {
		if err := encoder.EncodeToken(xml.StartElement{Name: xml.Name{Local: "dict"}}); err != nil {
			return err
		}
		for _, child := range value.dictionary {
			if err := encoder.EncodeElement(child.key, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
				return err
			}
			if err := encodePlistValue(encoder, child.value); err != nil {
				return err
			}
		}
		return encoder.EncodeToken(xml.EndElement{Name: xml.Name{Local: "dict"}})
	}
	return errors.New("plist value is empty")
}

// ChallengeConsumer atomically accepts an initial-enrolment challenge once.
type ChallengeConsumer interface {
	Consume(context.Context, string) (bool, error)
}

// EnrollmentRecorder commits challenge consumption and identity persistence together.
type EnrollmentRecorder interface {
	CheckChallenge(context.Context, string) (bool, error)
	ConsumeAndRecord(context.Context, string, *x509.Certificate) (bool, error)
}

// RevocationAuthorizer decides whether a current device certificate remains
// authorised to renew or update its identity.
type RevocationAuthorizer interface {
	AuthorizeCertificate(context.Context, *x509.Certificate) error
}

// DefaultDeviceCertificateLifetime is how long an issued device identity is
// valid. One year, matching what a production MDM issues: measured 2026-09-04
// against an Intune-enrolled Mac, whose device certificate ran 2026-01-26 to
// 2027-01-25 while its issuing CA ran to 2028-09-15. Apple specifies no
// lifetime at all: com.apple.security.scep carries Keysize, Key Type, Key
// Usage, CAFingerprint, Subject, Retries and RetryDelay, and nothing about
// validity. The SCEP server decides.
const DefaultDeviceCertificateLifetime = 365 * 24 * time.Hour

// SCEPAuthority is the in-process issuing authority. Its CA key is provided by
// composition from the instance secret store and is never persisted here.
type SCEPAuthority struct {
	Certificate *x509.Certificate
	Root        *x509.Certificate
	// Intermediates are the certificates between Certificate and Root when an
	// operator's own certificate authority signed the issuing certificate,
	// nearest the issuing certificate first. Empty when Root signed it.
	Intermediates []*x509.Certificate
	Key           *rsa.PrivateKey
	// CertificateLifetime is how long an issued device identity is valid from
	// issuance. It is deliberately independent of the CA's own expiry: tying
	// them gives every device in the fleet one shared expiry date and stops
	// enrolment entirely one RenewalWindow before it. Zero means
	// DefaultDeviceCertificateLifetime.
	CertificateLifetime time.Duration
	// RenewalWindow is the guard band before the CA's own expiry. No identity
	// is issued that would outlive it, and once inside the band nothing is
	// issued at all, so there is always time to stand up a successor CA.
	RenewalWindow time.Duration
	Challenges    ChallengeConsumer
	Revocations   RevocationAuthorizer
	Recorder      interface {
		RecordCertificate(context.Context, *x509.Certificate) error
		RecordRenewedCertificate(context.Context, *x509.Certificate, *x509.Certificate) error
	}
	Now func() time.Time
	// External, when set, serves enrolment requests whose token was reserved
	// for the operator's own CA. Nil keeps every request on the built-in CA.
	External ExternalIssuance
}

func (authority SCEPAuthority) certificateLifetime() time.Duration {
	if authority.CertificateLifetime > 0 {
		return authority.CertificateLifetime
	}
	return DefaultDeviceCertificateLifetime
}

// SCEPCapabilities is the public GetCACaps response. The device path check
// also uses it to distinguish this endpoint from an edge sign-in page.
const SCEPCapabilities = "AES\nPOSTPKIOperation\nSCEPStandard\nSHA-256\nRenewal\n"

// ServeHTTP provides CA discovery and PKIOperation at the frozen SCEP endpoint.
func (authority SCEPAuthority) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	ctx, end := obs.StartStep(request.Context(), obs.SurfaceSCEP, obs.StepDeviceRequest)
	defer end()
	request = request.WithContext(ctx)
	operation := closedSCEPOperation(request.URL.Query().Get("operation"))
	obs.RecordSCEPDetails(ctx, operation, obs.SCEPMessageUnknown)
	if request.URL.Path != scepPath {
		obs.RecordSCEPRefusal(ctx, obs.CauseSCEPPath, http.StatusNotFound, operation, obs.SCEPMessageUnknown)
		http.NotFound(response, request)
		return
	}
	if err := authority.validate(); err != nil {
		writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "SCEP authority unavailable", http.StatusServiceUnavailable, obs.CauseSCEPAuthority)
		return
	}
	switch operation {
	case obs.SCEPOperationGetCACaps:
		if request.Method != http.MethodGet {
			writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "method not allowed", http.StatusMethodNotAllowed, obs.CauseSCEPMethod)
			return
		}
		// RFC 8894 clients require AES and SHA-256 rather than a legacy
		// fallback. RenewalReq is supported by the authorised identity path.
		response.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(response, SCEPCapabilities)
	case obs.SCEPOperationGetCACert:
		if request.Method != http.MethodGet {
			writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "method not allowed", http.StatusMethodNotAllowed, obs.CauseSCEPMethod)
			return
		}
		certificates, err := scep.DegenerateCertificates(authority.chain())
		if err != nil {
			writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "SCEP authority unavailable", http.StatusServiceUnavailable, obs.CauseSCEPAuthority)
			return
		}
		response.Header().Set("Content-Type", "application/x-x509-ca-ra-cert")
		_, _ = response.Write(certificates)
	case obs.SCEPOperationPKI:
		if request.Method != http.MethodPost {
			writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "method not allowed", http.StatusMethodNotAllowed, obs.CauseSCEPMethod)
			return
		}
		authority.handlePKIOperation(response, request)
	default:
		writeSCEPRefusal(response, request, operation, obs.SCEPMessageUnknown, "unsupported SCEP operation", http.StatusBadRequest, obs.CauseSCEPOperation)
	}
}

func (authority SCEPAuthority) handlePKIOperation(response http.ResponseWriter, request *http.Request) {
	messageType := obs.SCEPMessageUnknown
	refuse := func(body string, status int, cause obs.Cause) {
		writeSCEPRefusal(response, request, obs.SCEPOperationPKI, messageType, body, status, cause)
	}
	refusePersistence := func(err error) {
		writeSCEPPersistenceRefusal(response, request, obs.SCEPOperationPKI, messageType, "SCEP identity persistence unavailable", http.StatusServiceUnavailable, obs.CauseSCEPPersistence, err)
	}
	defer func() { _ = request.Body.Close() }()
	request.Body = http.MaxBytesReader(response, request.Body, int64(maxSCEPRequestBytes))
	raw, err := io.ReadAll(request.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			refuse("SCEP request too large", http.StatusRequestEntityTooLarge, obs.CauseSCEPTooLarge)
			return
		}
		refuse("invalid SCEP request", http.StatusBadRequest, obs.CauseSCEPRead)
		return
	}
	message, err := ParseSCEPRequest(raw)
	if err != nil {
		refuse("invalid SCEP request", http.StatusBadRequest, obs.CauseSCEPParse)
		return
	}
	messageType = closedSCEPMessageType(message.MessageType)
	obs.RecordSCEPDetails(request.Context(), obs.SCEPOperationPKI, messageType)
	if message.MessageType != scep.PKCSReq && message.MessageType != scep.RenewalReq && message.MessageType != scep.UpdateReq {
		refuse("unsupported SCEP request", http.StatusBadRequest, obs.CauseSCEPMessageType)
		return
	}
	err = OpenSCEPRequest(message, authority.Certificate, authority.Key)
	if errors.Is(err, suppliedkey.ErrKey) {
		refuse("invalid SCEP request", http.StatusBadRequest, obs.CauseSCEPKey)
		return
	}
	if err != nil {
		refuse("invalid SCEP request", http.StatusBadRequest, obs.CauseSCEPEnvelope)
		return
	}
	if err := validateSCEPKey(message.CSR); err != nil {
		refuse("invalid SCEP request", http.StatusBadRequest, obs.CauseSCEPKey)
		return
	}
	if authority.relayExternal(response, request, message, raw) {
		return
	}
	atomicRecorder, atomicEnrollment := authority.Challenges.(EnrollmentRecorder)
	var renewalSigner *x509.Certificate
	if message.MessageType == scep.PKCSReq && atomicEnrollment {
		accepted, err := atomicRecorder.CheckChallenge(request.Context(), message.ChallengePassword)
		if err != nil {
			refuse("SCEP challenge service unavailable", http.StatusServiceUnavailable, obs.CauseSCEPChallengeUnavailable)
			return
		}
		if !accepted {
			refuse("SCEP challenge rejected", http.StatusForbidden, obs.CauseSCEPChallengeRejected)
			return
		}
	}
	if message.MessageType == scep.PKCSReq && !atomicEnrollment {
		accepted, consumeErr := authority.Challenges.Consume(request.Context(), message.ChallengePassword)
		if consumeErr != nil {
			refuse("SCEP challenge service unavailable", http.StatusServiceUnavailable, obs.CauseSCEPChallengeUnavailable)
			return
		}
		if !accepted {
			refuse("SCEP challenge rejected", http.StatusForbidden, obs.CauseSCEPChallengeRejected)
			return
		}
	} else if message.MessageType != scep.PKCSReq {
		var authorizeErr error
		renewalSigner, authorizeErr = authority.authorizeRenewal(request.Context(), raw)
		if errors.Is(authorizeErr, ErrIdentityServiceUnavailable) {
			refuse("SCEP identity service unavailable", http.StatusServiceUnavailable, obs.CauseSCEPIdentityUnavailable)
			return
		}
		if authorizeErr != nil || !bytes.Equal(renewalSigner.RawSubject, message.CSR.RawSubject) {
			refuse("SCEP certificate not authorised", http.StatusForbidden, obs.CauseSCEPIdentityUnauthorized)
			return
		}
	}
	certificate, err := authority.Sign(request.Context(), message.CSR)
	if err != nil {
		refuse("SCEP certificate issuance unavailable", http.StatusServiceUnavailable, obs.CauseSCEPIssuance)
		return
	}
	reply, err := SCEPSuccessReply(authority.Certificate, authority.Key, message, raw, certificate)
	if err != nil {
		refuse("SCEP certificate issuance unavailable", http.StatusServiceUnavailable, obs.CauseSCEPIssuance)
		return
	}
	if message.MessageType == scep.PKCSReq && atomicEnrollment {
		accepted, err := atomicRecorder.ConsumeAndRecord(request.Context(), message.ChallengePassword, certificate)
		if err != nil {
			refusePersistence(err)
			return
		}
		if !accepted {
			refuse("SCEP challenge rejected", http.StatusForbidden, obs.CauseSCEPChallengeRejected)
			return
		}
	} else if message.MessageType != scep.PKCSReq && authority.Recorder != nil {
		if err := authority.Recorder.RecordRenewedCertificate(request.Context(), renewalSigner, certificate); err != nil {
			refusePersistence(err)
			return
		}
	} else if authority.Recorder != nil {
		if err := authority.Recorder.RecordCertificate(request.Context(), certificate); err != nil {
			refuse("SCEP identity persistence unavailable", http.StatusServiceUnavailable, obs.CauseSCEPPersistence)
			return
		}
	}
	response.Header().Set("Content-Type", "application/x-pki-message")
	_, _ = response.Write(reply)
}

// ParseSCEPRequest reads a SCEP message from a device and verifies its
// signature, after checking the keys the message brings with it.
func ParseSCEPRequest(raw []byte) (*scep.PKIMessage, error) {
	if err := suppliedkey.CheckSigned(raw); err != nil {
		return nil, err
	}
	return scep.ParsePKIMessage(raw)
}

// OpenSCEPRequest decrypts the certificate request in message and verifies that
// the device holds its key. The SCEP library verifies as part of decrypting, so
// the request is decrypted here first to check the key it names. An unsupported
// key is suppliedkey.ErrKey.
func OpenSCEPRequest(message *scep.PKIMessage, certificate *x509.Certificate, key *rsa.PrivateKey) error {
	request, err := readSCEPRequest(message.Raw, certificate, key)
	if err != nil {
		return err
	}
	if !suppliedkey.Supported(request.PublicKey) {
		return suppliedkey.ErrKey
	}
	if err := message.DecryptPKIEnvelope(certificate, key); err != nil {
		return err
	}
	if message.CSRReqMessage == nil || message.CSR == nil {
		return errors.New("SCEP message carries no certificate request")
	}
	return nil
}

// readSCEPRequest answers the certificate request in raw without verifying it.
func readSCEPRequest(raw []byte, certificate *x509.Certificate, key *rsa.PrivateKey) (request *x509.CertificateRequest, err error) {
	// The CMS library can panic on malformed input.
	defer func() {
		if recover() != nil {
			request, err = nil, errors.New("SCEP envelope is malformed")
		}
	}()
	signed, err := suppliedkey.Parse(raw)
	if err != nil {
		return nil, err
	}
	enveloped, err := suppliedkey.Parse(signed.Content)
	if err != nil {
		return nil, err
	}
	der, err := enveloped.Decrypt(certificate, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(der)
}

// SCEPSuccessReply retains the SCEP success attributes and certificate bundle, but
// uses request-local AES128-CBC and SHA-256. The upstream Success method uses
// pkcs7's mutable process-global cipher (DES by default); changing that global
// during a request races every other CMS user in the server.
func SCEPSuccessReply(issuer *x509.Certificate, key *rsa.PrivateKey, message *scep.PKIMessage, raw []byte, certificate *x509.Certificate) ([]byte, error) {
	signedRequest, err := pkcs7.Parse(raw)
	if err != nil {
		return nil, err
	}
	// Encrypt only to the authenticated requester, not to arbitrary extra
	// certificates carried in the request's unauthenticated certificate set.
	recipient := signedRequest.GetOnlySigner()
	if recipient == nil {
		return nil, errors.New("SCEP reply requires exactly one signer")
	}
	bundle, err := scep.DegenerateCertificates([]*x509.Certificate{certificate})
	if err != nil {
		return nil, err
	}
	envelope, err := encryptSCEPReply(bundle, recipient)
	if err != nil {
		return nil, err
	}
	signed, err := pkcs7.NewSignedData(envelope)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	signed.AddCertificate(certificate)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	// RFC 8894 section 3.2.1: echo the request nonce as recipientNonce and
	// generate a fresh senderNonce for this response.
	attributes := pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}, Value: message.TransactionID},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}, Value: scep.SUCCESS},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}, Value: scep.CertRep},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}, Value: scep.SenderNonce(nonce)},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}, Value: scep.RecipientNonce(message.SenderNonce)},
	}}
	if err := signed.AddSigner(issuer, key, attributes); err != nil {
		return nil, err
	}
	return signed.Finish()
}

// CMS KeyTransRecipientInfo and EnvelopedData (RFC 5652 sections 6.1, 6.2.1).
// Only RSA PKCS#1 v1.5 key transport and AES128-CBC content encryption are
// emitted. Incoming message parsing and its accepted algorithm set stay in the
// existing SCEP library; this encoder does not introduce a new decryption path.
type scepReplyRecipient struct {
	Version         int
	IssuerAndSerial struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

type scepReplyEnvelope struct {
	Version    int
	Recipients []scepReplyRecipient `asn1:"set"`
	Content    struct {
		Type       asn1.ObjectIdentifier
		Algorithm  pkix.AlgorithmIdentifier
		Ciphertext []byte `asn1:"tag:0"`
	}
}

func encryptSCEPReply(content []byte, recipient *x509.Certificate) ([]byte, error) {
	return EncryptSCEPEnvelope(content, recipient, SCEPEnvelopeAES128)
}

// SCEPEnvelopeCipher is the content encryption of one request-local envelope.
type SCEPEnvelopeCipher int

const (
	// SCEPEnvelopeAES128 is AES128-CBC, what every reply to a device uses.
	SCEPEnvelopeAES128 SCEPEnvelopeCipher = iota
	// SCEPEnvelopeTripleDES is DES-EDE3-CBC, only for a request to an
	// operator's CA that does not advertise AES.
	SCEPEnvelopeTripleDES
)

// EncryptSCEPEnvelope builds a CMS EnvelopedData for one RSA recipient with a
// fresh content key. The cipher is chosen per call: the SCEP library's own
// builder reads a process-global setting, which a concurrent request can race.
func EncryptSCEPEnvelope(content []byte, recipient *x509.Certificate, algorithm SCEPEnvelopeCipher) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("SCEP envelope recipient is required")
	}
	key, ok := recipient.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("SCEP reply recipient must have an RSA key")
	}
	keyBytes, contentCipher, newBlock := 16, pkcs7.OIDEncryptionAlgorithmAES128CBC, aes.NewCipher
	switch algorithm {
	case SCEPEnvelopeAES128:
	case SCEPEnvelopeTripleDES:
		// #nosec G405 -- only towards an operator CA that advertises no AES; the envelope protects a certificate request, not a long-lived secret.
		keyBytes, contentCipher, newBlock = 24, pkcs7.OIDEncryptionAlgorithmDESEDE3CBC, des.NewTripleDESCipher
	default:
		return nil, errors.New("SCEP envelope cipher is unsupported")
	}
	contentKey := make([]byte, keyBytes)
	defer clear(contentKey)
	if _, err := rand.Read(contentKey); err != nil {
		return nil, err
	}
	block, err := newBlock(contentKey)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, block.BlockSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	// CMS uses PKCS#7 padding, including a full block for aligned plaintext.
	padding := block.BlockSize() - len(content)%block.BlockSize()
	padded := make([]byte, len(content)+padding)
	defer clear(padded)
	copy(padded, content)
	for i := len(content); i < len(padded); i++ {
		padded[i] = byte(padding) // #nosec G115 -- padding is between one and the cipher block size.
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	//nolint:staticcheck // RFC 5652 rsaEncryption key transport is required for iOS SCEP interoperability; only the fresh AES content key is encrypted here.
	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, key, contentKey)
	if err != nil {
		return nil, err
	}
	info := scepReplyRecipient{
		KeyEncryptionAlgorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue},
		EncryptedKey:           encryptedKey,
	}
	info.IssuerAndSerial.Issuer = asn1.RawValue{FullBytes: recipient.RawIssuer}
	info.IssuerAndSerial.SerialNumber = recipient.SerialNumber
	parameters, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}
	envelope := scepReplyEnvelope{Recipients: []scepReplyRecipient{info}}
	envelope.Content.Type = pkcs7.OIDData
	envelope.Content.Algorithm = pkix.AlgorithmIdentifier{
		Algorithm: contentCipher, Parameters: asn1.RawValue{FullBytes: parameters},
	}
	envelope.Content.Ciphertext = ciphertext
	der, err := asn1.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Type asn1.ObjectIdentifier
		Data asn1.RawValue `asn1:"explicit,tag:0"`
	}{Type: pkcs7.OIDEnvelopedData, Data: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}})
}

func (authority SCEPAuthority) validate() error {
	if authority.Certificate == nil || authority.Root == nil || authority.Key == nil || authority.RenewalWindow <= 0 || authority.Challenges == nil || authority.Revocations == nil {
		return errors.New("SCEP authority is incomplete")
	}
	return nil
}

func (authority SCEPAuthority) chain() []*x509.Certificate {
	if authority.Certificate.Equal(authority.Root) {
		return []*x509.Certificate{authority.Root}
	}
	chain := make([]*x509.Certificate, 0, len(authority.Intermediates)+2)
	chain = append(chain, authority.Certificate)
	chain = append(chain, authority.Intermediates...)
	return append(chain, authority.Root)
}

// SigningChain is the public hierarchy, issuing certificate first and root
// last: what a profile signed with the issuing key carries and verifies to.
func (authority SCEPAuthority) SigningChain() []*x509.Certificate { return authority.chain() }

// issuingPath is the issuing certificate and every intermediate above it,
// never the root: the certificates a verifier needs besides its trust anchor.
func (authority SCEPAuthority) issuingPath() []*x509.Certificate {
	return append([]*x509.Certificate{authority.Certificate}, authority.Intermediates...)
}

func validateSCEPKey(request *x509.CertificateRequest) error {
	key, ok := request.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() != 2048 {
		return errors.New("SCEP certificate key must be RSA 2048")
	}
	return nil
}

func (authority SCEPAuthority) authorizeRenewal(ctx context.Context, raw []byte) (*x509.Certificate, error) {
	signed, err := pkcs7.Parse(raw)
	if err != nil {
		return nil, err
	}
	signer := signed.GetOnlySigner()
	if signer == nil {
		return nil, errors.New("SCEP renewal requires exactly one signer certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Root)
	intermediates := x509.NewCertPool()
	for _, certificate := range authority.issuingPath() {
		intermediates.AddCert(certificate)
	}
	for _, certificate := range signed.Certificates {
		intermediates.AddCert(certificate)
	}
	// The request may omit the issuing CA and the chain above it. They are
	// configured public material, never an additional trust anchor.
	signed.Certificates = append(signed.Certificates, authority.issuingPath()...)
	if err := signed.VerifyWithChainAtTime(roots, authority.now()); err != nil {
		return nil, err
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   authority.now(),
		// Any, because issued identities deliberately carry no extended key
		// usage. Naming clientAuth here would only pass by way of Go treating an
		// absent EKU as unrestricted, which is an accident rather than a rule.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, err
	}
	if err := authority.Revocations.AuthorizeCertificate(ctx, signer); err != nil {
		return nil, err
	}
	return signer, nil
}

func (authority SCEPAuthority) now() time.Time {
	if authority.Now != nil {
		return authority.Now()
	}
	return time.Now()
}

func (authority SCEPAuthority) identityExpiry(issuedAt time.Time) time.Time {
	return minTime(issuedAt.Add(authority.certificateLifetime()), authority.Certificate.NotAfter.Add(-authority.RenewalWindow))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (authority SCEPAuthority) issue(request *x509.CertificateRequest) (*x509.Certificate, error) {
	// One clock reading for the guard, the lifetime and NotBefore. Calling
	// now() three times lets NotBefore land after a NotAfter that was capped to
	// a ceiling only microseconds away.
	issuedAt := authority.now()
	// The identity gets its own lifetime, capped by the issuing CA's guard band.
	notAfter := authority.identityExpiry(issuedAt)
	if !notAfter.After(issuedAt) {
		return nil, errors.New("SCEP authority is inside its renewal window")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               request.Subject,
		NotBefore:             issuedAt,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		// No extended key usage, matching what a production MDM issues and what
		// the certificate is actually for. Under SignMessage (BMC-0118 D7) this
		// identity signs the Mdm-Signature CMS header; it is not a TLS client
		// credential, and clientAuth would name a purpose it is never used for.
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		DNSNames:       request.DNSNames,
		EmailAddresses: request.EmailAddresses,
		IPAddresses:    request.IPAddresses,
		URIs:           request.URIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.Certificate, request.PublicKey, authority.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func identityPayload(config Config) plistValue {
	if !config.Issuance.acme {
		challenge, commonName := config.Issuance.challenge, config.SCEPUUID
		if config.Issuance.caChallenge != "" {
			// External issuer: the request must carry the CA's own challenge, so
			// BrewMDM's one-time token rides in the subject common name instead.
			challenge, commonName = config.Issuance.caChallenge, config.Issuance.challenge
		}
		return dictionaryValue(
			entry("PayloadType", stringValue("com.apple.security.scep")),
			entry("PayloadVersion", integerValue(1)),
			entry("PayloadIdentifier", stringValue(config.Identifier+".scep")),
			entry("PayloadUUID", stringValue(config.SCEPUUID)),
			entry("PayloadDisplayName", stringValue("BrewMDM Device Identity")),
			entry("PayloadContent", dictionaryValue(
				entry("URL", stringValue(config.SCEPURL.String())),
				entry("Name", stringValue("BrewMDM Device Identity")),
				entry("Challenge", stringValue(challenge)),
				entry("Key Type", stringValue("RSA")),
				entry("Keysize", integerValue(2048)),
				// Apple defaults this to true; nothing in BrewMDM exports the MDM identity key.
				entry("KeyIsExtractable", booleanValue(false)),
				entry("Subject", arrayValue(arrayValue(arrayValue(stringValue("CN"), stringValue(commonName))))),
			)),
		)
	}
	directory := url.URL{Scheme: "https", Host: config.ServerURL.Host, Path: acmePath + "directory"}
	entries := []plistEntry{
		entry("PayloadType", stringValue("com.apple.security.acme")),
		entry("PayloadVersion", integerValue(1)),
		entry("PayloadIdentifier", stringValue(config.Identifier+".acme")),
		entry("PayloadUUID", stringValue(config.SCEPUUID)),
		entry("PayloadDisplayName", stringValue("BrewMDM Device Identity")),
		entry("DirectoryURL", stringValue(directory.String())),
		entry("ClientIdentifier", stringValue(config.Issuance.challenge)),
		entry("HardwareBound", booleanValue(true)), entry("Attest", booleanValue(true)),
		entry("KeyType", stringValue("ECSECPrimeRandom")), entry("KeySize", integerValue(256)), entry("UsageFlags", integerValue(1)),
		entry("Subject", arrayValue(arrayValue(arrayValue(stringValue("CN"), stringValue(config.SCEPUUID))))),
	}
	if config.Variant.Platform == PlatformMacOS {
		entries = append(entries, entry("KeyIsExtractable", booleanValue(false)), entry("AllowAllAppsAccess", booleanValue(false)))
	}
	return dictionaryValue(entries...)
}
