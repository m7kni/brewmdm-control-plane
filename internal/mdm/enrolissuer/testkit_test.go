package enrolissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

const testChallenge = "operator-ca-static-challenge"

var testOwner = auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "33333333-3333-4333-8333-333333333333"}

// Key generation dominates these tests under the race detector, so a handful
// of keys are made once and shared. No test changes a key.
const (
	keyRoot = iota
	keyIssuing
	keyStranger
	keyDevice
	keyOtherDevice
	keyBuiltIn
	keyRelaySigner
	keyRegistration
	keyCount
)

var (
	testKeysOnce [keyCount]sync.Once
	testKeys     [keyCount]*rsa.PrivateKey
	testSerial   atomic.Int64
)

func testKey(t *testing.T, index int) *rsa.PrivateKey {
	t.Helper()
	testKeysOnce[index].Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKeys[index] = key
	})
	return testKeys[index]
}

func testLimits(t *testing.T) adminapi.EnrolmentIssuerLimits {
	t.Helper()
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

// count is a limit as an int.
func count(limit uint64) int {
	return int(limit) // #nosec G115 -- the limits reader keeps every limit below MaxInt32.
}

// certify signs template with parent, or with itself when parent is nil.
func certify(t *testing.T, template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	certificate, err := certifyWith(template, parent, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func certifyWith(template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	template.SerialNumber = big.NewInt(1000 + testSerial.Add(1))
	if template.NotBefore.IsZero() {
		template.NotBefore = time.Now().Add(-time.Hour)
	}
	if template.NotAfter.IsZero() {
		template.NotAfter = time.Now().Add(2 * 365 * 24 * time.Hour)
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func authorityTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
}

// operatorPKI is an operator's hierarchy: a root, the issuing CA under it that
// answers SCEP, and an unrelated CA that the Owner never uploaded.
type operatorPKI struct {
	root, issuing, stranger          *x509.Certificate
	rootKey, issuingKey, strangerKey *rsa.PrivateKey
}

func newOperatorPKI(t *testing.T) operatorPKI {
	t.Helper()
	out := operatorPKI{rootKey: testKey(t, keyRoot), issuingKey: testKey(t, keyIssuing), strangerKey: testKey(t, keyStranger)}
	out.root = certify(t, authorityTemplate("Operator Root"), nil, &out.rootKey.PublicKey, out.rootKey)
	out.issuing = certify(t, authorityTemplate("Operator Issuing CA"), out.root, &out.issuingKey.PublicKey, out.rootKey)
	out.stranger = certify(t, authorityTemplate("Unrelated CA"), nil, &out.strangerKey.PublicKey, out.strangerKey)
	return out
}

func pemOf(certificates ...*x509.Certificate) string {
	var out []byte
	for _, certificate := range certificates {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	return string(out)
}

// fakeCustody stands in for the instance key: it binds a ciphertext to its
// record and keeps the plaintext out of the stored bytes, which is all the
// service relies on. The real sealing has its own tests.
type fakeCustody struct{}

func custodyMask(recordID string) []byte {
	mask := sha256.Sum256([]byte(recordID))
	return mask[:]
}

func (fakeCustody) SealMDMEnrolmentIssuerConnection(_ context.Context, recordID string, plaintext []byte) (brewcrypto.SealedMDMEnrolmentIssuerConnection, error) {
	mask := custodyMask(recordID)
	ciphertext := make([]byte, len(plaintext))
	for index, value := range plaintext {
		ciphertext[index] = value ^ mask[index%len(mask)]
	}
	return brewcrypto.SealedMDMEnrolmentIssuerConnection{DEKGeneration: 1, AADVersion: 1, Nonce: make([]byte, 12), Ciphertext: ciphertext, Tag: mask[:16]}, nil
}

func (custody fakeCustody) OpenMDMEnrolmentIssuerConnectionInTx(ctx context.Context, _ pgx.Tx, recordID string, sealed brewcrypto.SealedMDMEnrolmentIssuerConnection) ([]byte, error) {
	return custody.OpenMDMEnrolmentIssuerConnection(ctx, recordID, sealed)
}

func (fakeCustody) OpenMDMEnrolmentIssuerConnection(_ context.Context, recordID string, sealed brewcrypto.SealedMDMEnrolmentIssuerConnection) ([]byte, error) {
	mask := custodyMask(recordID)
	if !bytes.Equal(sealed.Tag, mask[:16]) {
		return nil, brewcrypto.ErrMDMEnrolmentIssuerConnectionRefused
	}
	plaintext := make([]byte, len(sealed.Ciphertext))
	for index, value := range sealed.Ciphertext {
		plaintext[index] = value ^ mask[index%len(mask)]
	}
	return plaintext, nil
}

type memoryToken struct {
	issuer      uuid.UUID
	expires     time.Time
	consumed    bool
	attemptedAt time.Time
}

// memoryStore is the Store and the Recorder of these tests. It keeps the
// rules the Postgres binding will enforce in SQL: one draft, one active
// issuer, forward-only states, single-use tokens and one attempt an interval.
type memoryStore struct {
	mu         sync.Mutex
	draft      *Issuer
	active     *Issuer
	retired    []Issuer
	health     map[uuid.UUID]Health
	tokens     map[[32]byte]*memoryToken
	recorded   []*x509.Certificate
	unrecorded []UnrecordedLeaf
	events     []string
	recordErr  error
	now        func() time.Time
}

func newMemoryStore() *memoryStore {
	return &memoryStore{health: map[uuid.UUID]Health{}, tokens: map[[32]byte]*memoryToken{}, now: time.Now}
}

func (store *memoryStore) authorised(session auth.Session) error {
	if session.UserID == "" {
		return ErrForbidden
	}
	return nil
}

func (store *memoryStore) Read(_ context.Context, session auth.Session) (Snapshot, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.authorised(session); err != nil {
		return Snapshot{}, err
	}
	out := Snapshot{ExpiryWarningDays: 30}
	if store.draft != nil {
		draft := *store.draft
		out.Draft = &draft
	}
	if store.active != nil {
		active := *store.active
		out.Active, out.Health = &active, store.health[active.ID]
	}
	return out, nil
}

func (store *memoryStore) RevocationsDue(_ context.Context, session auth.Session, _ *RevocationCursor, _ int) ([]RevocationDue, error) {
	return nil, store.authorised(session)
}

func (store *memoryStore) Authorize(_ context.Context, session auth.Session) error {
	return store.authorised(session)
}

func (store *memoryStore) SaveDraft(_ context.Context, session auth.Session, draft Issuer) (Issuer, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.authorised(session); err != nil {
		return Issuer{}, err
	}
	if draft.State != StateDraft {
		return Issuer{}, ErrInvalid
	}
	draft.SavedAt = store.now()
	store.draft = &draft
	store.events = append(store.events, "saved "+draft.ID.String())
	return draft, nil
}

func (store *memoryStore) Activate(_ context.Context, session auth.Session, id uuid.UUID) (Issuer, uuid.UUID, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.authorised(session); err != nil {
		return Issuer{}, uuid.Nil, err
	}
	if store.draft == nil || store.draft.ID != id {
		return Issuer{}, uuid.Nil, ErrConflict
	}
	previous := uuid.Nil
	if store.active != nil {
		previous = store.active.ID
		old := *store.active
		old.State = StateRetired
		store.retired = append(store.retired, old)
	}
	activated := *store.draft
	activated.State, activated.ActivatedAt = StateActive, store.now()
	store.active, store.draft = &activated, nil
	store.events = append(store.events, "activated "+activated.ID.String()+" after "+previous.String())
	return activated, previous, nil
}

func (store *memoryStore) DiscardDraft(_ context.Context, session auth.Session, id uuid.UUID) (Issuer, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.authorised(session); err != nil {
		return Issuer{}, err
	}
	if store.draft == nil || store.draft.ID != id {
		return Issuer{}, ErrConflict
	}
	discarded := *store.draft
	store.draft = nil
	store.events = append(store.events, "discarded "+discarded.ID.String())
	return discarded, nil
}

func (store *memoryStore) Retire(_ context.Context, session auth.Session) (Issuer, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.authorised(session); err != nil {
		return Issuer{}, err
	}
	if store.active == nil {
		return Issuer{}, ErrConflict
	}
	retired := *store.active
	retired.State = StateRetired
	store.retired, store.active = append(store.retired, retired), nil
	store.events = append(store.events, "retired "+retired.ID.String())
	return retired, nil
}

func (store *memoryStore) ActiveForReservation(context.Context, pgx.Tx) (Issuer, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.active == nil {
		return Issuer{}, false, nil
	}
	return *store.active, true, nil
}

func (store *memoryStore) live(digest [32]byte) (*memoryToken, bool) {
	token, ok := store.tokens[digest]
	if !ok || token.consumed || !store.now().Before(token.expires) || store.active == nil || store.active.ID != token.issuer {
		return nil, false
	}
	return token, true
}

func (store *memoryStore) TokenIssuer(_ context.Context, digest [32]byte) (Issuer, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, ok := store.live(digest); !ok {
		return Issuer{}, false, nil
	}
	return *store.active, true, nil
}

func (store *memoryStore) ClaimAttempt(_ context.Context, digest [32]byte, interval time.Duration) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	token, ok := store.live(digest)
	if !ok {
		return false, nil
	}
	now := store.now()
	if !token.attemptedAt.IsZero() && now.Sub(token.attemptedAt) < interval {
		return false, nil
	}
	token.attemptedAt = now
	return true, nil
}

func (store *memoryStore) RecordIssued(_ context.Context, issuer uuid.UUID, lifetime time.Duration) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	health := store.health[issuer]
	health.LastIssuedAt, health.LastIssuedLifetime, health.ConsecutiveFailures = store.now(), lifetime, 0
	store.health[issuer] = health
	return nil
}

func (store *memoryStore) RecordFailure(_ context.Context, issuer uuid.UUID, cause string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	health := store.health[issuer]
	health.LastFailureAt, health.LastFailureCause = store.now(), cause
	health.ConsecutiveFailures++
	store.health[issuer] = health
	return nil
}

func (store *memoryStore) NoteUnrecorded(_ context.Context, leaf UnrecordedLeaf) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.unrecorded = append(store.unrecorded, leaf)
	return nil
}

func (store *memoryStore) ConsumeAndRecordExternal(_ context.Context, value string, issuer uuid.UUID, certificate *x509.Certificate) (bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.recordErr != nil {
		return false, store.recordErr
	}
	token, ok := store.live(sha256.Sum256([]byte(value)))
	if !ok || token.issuer != issuer {
		return false, nil
	}
	token.consumed = true
	store.recorded = append(store.recorded, certificate)
	return true, nil
}

// reserve does what the profile reservation does for the active issuer: it
// stores the digest of a fresh token and hands the token back.
func (store *memoryStore) reserve(t *testing.T) string {
	t.Helper()
	material := make([]byte, 16)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	value := hex.EncodeToString(material)
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.active == nil {
		t.Fatal("no active issuer to reserve for")
	}
	store.tokens[sha256.Sum256([]byte(value))] = &memoryToken{issuer: store.active.ID, expires: store.now().Add(15 * time.Minute)}
	return value
}

func sha256Of(value string) [32]byte { return sha256.Sum256([]byte(value)) }

func (store *memoryStore) token(value string) *memoryToken {
	return store.tokens[sha256Of(value)]
}

func (store *memoryStore) activeHealth() Health {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.active == nil {
		return Health{}
	}
	return store.health[store.active.ID]
}

// SCEP attributes the synthetic CA writes that the client only reads.
var (
	oidSCEPPKIStatus       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo        = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPRecipientNonce  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	upstreamDetailCanary   = "UPSTREAM-DETAIL-THAT-MUST-NOT-LEAK"
	errSyntheticCARejected = errors.New("synthetic CA refused the request")
)

// syntheticCA is an operator's SCEP CA served over real HTTP. A mode makes it
// misbehave in one named way.
type syntheticCA struct {
	pki    operatorPKI
	server *httptest.Server
	// registration, when set, is a registration authority certificate: requests
	// are encrypted to it and it signs the replies.
	registration    *x509.Certificate
	registrationKey *rsa.PrivateKey
	otherDevice     *rsa.PrivateKey
	replyCipher     enrol.SCEPEnvelopeCipher
	oversize        int
	// accepts is the static challenge the CA wants, and lifetime is how long
	// its certificates run.
	accepts  string
	lifetime time.Duration

	mu            sync.Mutex
	capabilities  string
	mode          string
	operations    []string
	messages      []string
	requestCipher asn1.ObjectIdentifier
	requestDigest asn1.ObjectIdentifier
	request       []byte
	challenge     string
	issued        []*x509.Certificate
	faults        []error
}

func newSyntheticCA(t *testing.T, pki operatorPKI, capabilities string) *syntheticCA {
	t.Helper()
	ca := &syntheticCA{pki: pki, capabilities: capabilities, otherDevice: testKey(t, keyOtherDevice), oversize: count(testLimits(t).UpstreamResponseBytes) + 1, accepts: testChallenge, lifetime: 365 * 24 * time.Hour}
	ca.server = httptest.NewServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.server.Close)
	return ca
}

func (ca *syntheticCA) url() string { return ca.server.URL + "/pki/scep" }

func (ca *syntheticCA) set(mode string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.mode = mode
}

func (ca *syntheticCA) count(operation string) int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	total := 0
	for _, seen := range ca.operations {
		if seen == operation {
			total++
		}
	}
	return total
}

func (ca *syntheticCA) total() int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return len(ca.operations)
}

// seen answers the operations so far and the CA identifier each carried.
func (ca *syntheticCA) seen() (operations, messages []string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return append([]string(nil), ca.operations...), append([]string(nil), ca.messages...)
}

// lastRequest answers what the CA read from the last PKCSReq.
func (ca *syntheticCA) lastRequest() (request []byte, challenge string, cipher, digest asn1.ObjectIdentifier) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.request, ca.challenge, ca.requestCipher, ca.requestDigest
}

func (ca *syntheticCA) issuedCount() int {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return len(ca.issued)
}

// configure changes how the CA is set up, before it is used.
func (ca *syntheticCA) configure(change func(*syntheticCA)) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	change(ca)
}

// check fails the test for anything the CA could not do as a CA: a request it
// could not read is a defect in the client, not a refusal under test.
func (ca *syntheticCA) check(t *testing.T) {
	t.Helper()
	ca.mu.Lock()
	defer ca.mu.Unlock()
	for _, fault := range ca.faults {
		t.Errorf("synthetic CA: %v", fault)
	}
}

func (ca *syntheticCA) serve(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	operation := r.URL.Query().Get("operation")
	if r.URL.Path != "/pki/scep" {
		operation = "followed " + r.URL.Path
	}
	ca.operations = append(ca.operations, operation)
	ca.messages = append(ca.messages, r.URL.Query().Get("message"))
	switch {
	case ca.mode == "status":
		http.Error(w, upstreamDetailCanary, http.StatusInternalServerError)
	case ca.mode == "redirect":
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	case ca.mode == "slow":
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	case operation == "GetCACaps" && r.Method == http.MethodGet:
		_, _ = io.WriteString(w, ca.capabilities)
	case operation == "GetCACert" && r.Method == http.MethodGet:
		ca.certificates(w)
	case operation == "PKIOperation" && r.Method == http.MethodPost:
		reply, err := ca.sign(r)
		if err != nil {
			if !errors.Is(err, errSyntheticCARejected) {
				ca.faults = append(ca.faults, err)
			}
			http.Error(w, upstreamDetailCanary, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-pki-message")
		_, _ = w.Write(reply)
	default:
		http.Error(w, upstreamDetailCanary, http.StatusBadRequest)
	}
}

func (ca *syntheticCA) certificates(w http.ResponseWriter) {
	switch ca.mode {
	case "untrusted-ca":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(ca.pki.stranger.Raw)
	case "not-certificates":
		_, _ = io.WriteString(w, "<html>"+upstreamDetailCanary+"</html>")
	case "single-certificate":
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		_, _ = w.Write(ca.pki.issuing.Raw)
	default:
		chain := []*x509.Certificate{ca.pki.issuing, ca.pki.root}
		if ca.registration != nil {
			chain = append([]*x509.Certificate{ca.registration}, chain...)
		}
		bundle, err := scep.DegenerateCertificates(chain)
		if err != nil {
			ca.faults = append(ca.faults, err)
			http.Error(w, upstreamDetailCanary, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-ra-cert")
		_, _ = w.Write(bundle)
	}
}

// sign reads a PKCSReq as a CA would and answers according to the mode.
func (ca *syntheticCA) sign(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if r.Header.Get("Content-Type") != "application/x-pki-message" {
		return nil, errors.New("request content type is not a PKI message")
	}
	message, err := scep.ParsePKIMessage(raw)
	if err != nil {
		return nil, err
	}
	if message.MessageType != scep.PKCSReq {
		return nil, errors.New("request is not a PKCSReq")
	}
	recipient, recipientKey := ca.pki.issuing, ca.pki.issuingKey
	if ca.registration != nil {
		recipient, recipientKey = ca.registration, ca.registrationKey
	}
	if err := message.DecryptPKIEnvelope(recipient, recipientKey); err != nil {
		return nil, err
	}
	if message.CSRReqMessage == nil || message.CSR == nil || message.CSR.CheckSignature() != nil {
		return nil, errors.New("request carries no valid certificate request")
	}
	parsed, err := pkcs7.Parse(raw)
	if err != nil {
		return nil, err
	}
	signer := parsed.GetOnlySigner()
	if signer == nil || len(parsed.Signers) != 1 {
		return nil, errors.New("request does not have exactly one signer")
	}
	cipher, err := contentCipher(parsed.Content)
	if err != nil {
		return nil, err
	}
	ca.requestCipher, ca.requestDigest = cipher, parsed.Signers[0].DigestAlgorithm.Algorithm
	ca.request, ca.challenge = message.CSR.Raw, message.ChallengePassword
	if message.ChallengePassword != ca.accepts {
		return nil, errSyntheticCARejected
	}

	status := scep.SUCCESS
	replySigner, replyKey := recipient, recipientKey
	transaction, nonce := message.TransactionID, []byte(message.SenderNonce)
	switch ca.mode {
	case "garbage":
		return []byte("this is not a CMS message"), nil
	case "oversize":
		return bytes.Repeat([]byte{0x30}, ca.oversize), nil
	case "pending":
		status = scep.PENDING
	case "failure":
		status = scep.FAILURE
	case "stranger-signed":
		replySigner, replyKey = ca.pki.stranger, ca.pki.strangerKey
	case "wrong-nonce":
		nonce = bytes.Repeat([]byte{7}, len(nonce))
	case "wrong-transaction":
		transaction = "another-transaction"
	}
	var content []byte
	if status == scep.SUCCESS {
		leaf, err := ca.issue(message.CSR)
		if err != nil {
			return nil, err
		}
		ca.issued = append(ca.issued, leaf)
		// A CA commonly returns its own certificate with the new one.
		bundle, err := scep.DegenerateCertificates([]*x509.Certificate{ca.pki.issuing, leaf})
		if err != nil {
			return nil, err
		}
		if content, err = enrol.EncryptSCEPEnvelope(bundle, signer, ca.replyCipher); err != nil {
			return nil, err
		}
	}
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	fresh := make([]byte, 16)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	attributes := []pkcs7.Attribute{
		{Type: oidSCEPTransactionID, Value: transaction},
		{Type: oidSCEPPKIStatus, Value: status},
		{Type: oidSCEPMessageType, Value: scep.CertRep},
		{Type: oidSCEPSenderNonce, Value: scep.SenderNonce(fresh)},
		{Type: oidSCEPRecipientNonce, Value: scep.RecipientNonce(nonce)},
	}
	if status == scep.FAILURE {
		attributes = append(attributes, pkcs7.Attribute{Type: oidSCEPFailInfo, Value: scep.BadRequest})
	}
	if err := signed.AddSigner(replySigner, replyKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attributes}); err != nil {
		return nil, err
	}
	return signed.Finish()
}

// issue signs the request, or signs something BrewMDM must refuse.
func (ca *syntheticCA) issue(request *x509.CertificateRequest) (*x509.Certificate, error) {
	public, ok := request.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("request key is not RSA")
	}
	now := time.Now()
	template := &x509.Certificate{
		RawSubject: request.RawSubject, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ca.lifetime),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	parent, parentKey := ca.pki.issuing, ca.pki.issuingKey
	switch ca.mode {
	case "wrong-key":
		public = &ca.otherDevice.PublicKey
	case "ca-leaf":
		template.IsCA, template.BasicConstraintsValid = true, true
		template.KeyUsage |= x509.KeyUsageCertSign
	case "no-signature-usage":
		template.KeyUsage = x509.KeyUsageKeyEncipherment
	case "short-lived":
		template.NotAfter = now.Add(24 * time.Hour)
	case "not-yet-valid":
		template.NotBefore = now.Add(time.Hour)
	case "expired":
		template.NotBefore, template.NotAfter = now.Add(-48*time.Hour), now.Add(-time.Hour)
	case "foreign-issuer":
		parent, parentKey = ca.pki.stranger, ca.pki.strangerKey
	}
	return certifyWith(template, parent, public, parentKey)
}

// contentCipher decodes the CMS EnvelopedData and answers its content
// encryption algorithm: what is actually on the wire.
func contentCipher(raw []byte) (asn1.ObjectIdentifier, error) {
	var content struct {
		Type asn1.ObjectIdentifier
		Data asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(raw, &content); err != nil || len(rest) != 0 || !content.Type.Equal(pkcs7.OIDEnvelopedData) {
		return nil, errors.New("content is not CMS enveloped data")
	}
	var envelope struct {
		Version    int
		Recipients asn1.RawValue
		Content    struct {
			Type       asn1.ObjectIdentifier
			Algorithm  pkix.AlgorithmIdentifier
			Ciphertext asn1.RawValue `asn1:"tag:0"`
		}
	}
	if rest, err := asn1.Unmarshal(content.Data.Bytes, &envelope); err != nil || len(rest) != 0 {
		return nil, errors.New("CMS envelope is malformed")
	}
	return envelope.Content.Algorithm.Algorithm, nil
}

// fixture is a service wired to a synthetic CA, an in-memory store and a
// relay, with loopback allowed so the CA can be reached.
type fixture struct {
	pki     operatorPKI
	ca      *syntheticCA
	store   *memoryStore
	service *Service
	relay   *Relay
}

func newFixture(t *testing.T, capabilities string) *fixture {
	t.Helper()
	out := &fixture{pki: newOperatorPKI(t), store: newMemoryStore()}
	out.ca = newSyntheticCA(t, out.pki, capabilities)
	service, err := newService(Config{Store: out.store, Custody: fakeCustody{}, Limits: testLimits(t), OwnOrigins: []string{"https://mdm.example.test", "https://console.example.test"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	// The request signer is an ordinary RSA key; share one instead of
	// generating it for every fixture.
	service.upstream.signerOnce.Do(func() { service.upstream.signerKey = testKey(t, keyRelaySigner) })
	out.service = service
	if out.relay, err = service.Relay(out.store); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.ca.check(t) })
	return out
}

func (f *fixture) input() Input {
	return Input{DisplayName: "Corporate device CA", URL: f.ca.url(), CAIdentifier: "devices", Challenge: testChallenge, CACertificatesPEM: pemOf(f.pki.root, f.pki.issuing)}
}

// activate saves the standard draft and activates it.
func (f *fixture) activate(t *testing.T) View {
	t.Helper()
	ctx := context.Background()
	if _, err := f.service.SaveDraft(ctx, testOwner, f.input()); err != nil {
		t.Fatal(err)
	}
	result, view, err := f.service.Activate(ctx, testOwner)
	if err != nil || result != ResultOK || view.State != StateActive {
		t.Fatalf("activation = %q, %+v, %v", result, view, err)
	}
	return view
}

// deviceRequest is what an enrolling device sends: a request for its own key,
// subject the token, carrying the challenge its profile gave it.
func deviceRequest(t *testing.T, key *rsa.PrivateKey, token, challenge string, change func(*x509.CertificateRequest)) *x509.CertificateRequest {
	t.Helper()
	template := x509util.CertificateRequest{ChallengePassword: challenge}
	template.Subject = pkix.Name{CommonName: token}
	if change != nil {
		change(&template.CertificateRequest)
	}
	der, err := x509util.CreateCertificateRequest(rand.Reader, &template, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request
}
