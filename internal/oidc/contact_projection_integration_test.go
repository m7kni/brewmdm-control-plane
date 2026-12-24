package oidc

import (
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/quotadb"
)

// Verified report contacts projected at sign-in (#1667 AC4 and AC5). Every
// sign-in drives the real start and callback routes of the startup-bound
// composition against the fake provider.

const (
	contactAddress      = "reports.person@contact.example.test"
	contactOtherAddress = "reports.other@contact.example.test"
)

type contactRow struct {
	ID       uuid.UUID
	State    string
	Identity uuid.UUID
	Index    []byte
}

// contactHarness boots the startup-bound composition with the optional
// transaction-bound email cipher over an initialised envelope.
func contactHarness(t *testing.T) *emergencyHarness {
	t.Helper()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	fixture := &displayFixture{harness: h.db, ctx: h.ctx}
	fixture.initializeCipher(t)
	h.factory.WithContactCipher(fixture.factory)
	return h
}

func (h *emergencyHarness) contacts(user uuid.UUID) []contactRow {
	h.t.Helper()
	rows, err := h.db.AdminPool().Query(h.ctx, `SELECT id, state, oidc_identity_id, blind_index FROM user_email_identities WHERE user_id = $1 AND source = 'oidc' ORDER BY created_at, id`, user)
	if err != nil {
		h.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (contactRow, error) {
		var c contactRow
		return c, row.Scan(&c.ID, &c.State, &c.Identity, &c.Index)
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *emergencyHarness) verifiedContact(user uuid.UUID) (contactRow, bool) {
	h.t.Helper()
	for _, c := range h.contacts(user) {
		if c.State == "verified" {
			return c, true
		}
	}
	return contactRow{}, false
}

func (h *emergencyHarness) signInWith(subject string, claims map[string]any) {
	h.t.Helper()
	merged := map[string]any{"sub": subject}
	for k, v := range claims {
		merged[k] = v
	}
	if recorder := h.signIn(merged); recorder.Code != http.StatusSeeOther || sessionCookie(recorder) == "" {
		h.t.Fatalf("sign-in of %s = %d, want a session", subject, recorder.Code)
	}
}

func verifiedEmail(address string) map[string]any {
	return map[string]any{"email": address, "email_verified": true}
}

func TestContactProjectionFollowsTheVerifiedAddress(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	user := h.ordinaryUser("contact-subject", "auditor")
	identity := uuid.UUID{}
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT id FROM oidc_identities WHERE user_id = $1`, user).Scan(&identity); err != nil {
		t.Fatal(err)
	}

	h.signInWith("contact-subject", verifiedEmail(contactAddress))
	first, ok := h.verifiedContact(user)
	if !ok || first.Identity != identity {
		t.Fatalf("verified address produced no contact bound to the verifying identity: %+v", h.contacts(user))
	}
	var source, state string
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT source, state FROM user_email_identities WHERE id = $1`, first.ID).Scan(&source, &state); err != nil || source != "oidc" || state != "verified" {
		t.Fatalf("contact provenance = %q/%q, %v", source, state, err)
	}

	h.signInWith("contact-subject", verifiedEmail(contactAddress))
	if again, _ := h.verifiedContact(user); again.ID != first.ID || len(h.contacts(user)) != 1 {
		t.Fatal("the same verified address did not keep its contact ID")
	}

	h.signInWith("contact-subject", verifiedEmail(contactOtherAddress))
	second, ok := h.verifiedContact(user)
	if !ok || second.ID == first.ID {
		t.Fatal("a changed address kept the old contact ID")
	}
	if rows := h.contacts(user); len(rows) != 2 || rows[0].State != "disabled" {
		t.Fatalf("the replaced contact was not retired: %+v", rows)
	}

	// Absent, unverified, string-typed and aliased verification all suppress mail.
	for name, claims := range map[string]map[string]any{
		"absent":     {},
		"unverified": {"email": contactOtherAddress, "email_verified": false},
		"string":     {"email": contactOtherAddress, "email_verified": "true"},
		"malformed":  {"email": "not an address", "email_verified": true},
	} {
		h.signInWith("contact-subject", verifiedEmail(contactAddress))
		if _, ok := h.verifiedContact(user); !ok {
			t.Fatalf("%s: setup left no contact", name)
		}
		h.signInWith("contact-subject", claims)
		if _, ok := h.verifiedContact(user); ok {
			t.Fatalf("%s: unusable data left a current contact", name)
		}
	}

	// A fresh verification after retirement is a new ID for the same actor.
	last := h.contacts(user)
	h.signInWith("contact-subject", verifiedEmail(contactAddress))
	revived, _ := h.verifiedContact(user)
	for _, old := range last {
		if old.ID == revived.ID {
			t.Fatal("a later verified match revived a retired contact ID")
		}
	}
}

// Every contact change at sign-in is audited once, as a fact about that user
// and never an address. A sign-in that changes nothing records nothing.
func TestContactChangesAreAudited(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	user := h.ordinaryUser("audited-subject", "auditor")
	want := func(when string, verified, retired int) {
		t.Helper()
		for change, n := range map[string]int{"verified": verified, "retired": retired} {
			if got := h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'user.contact.changed' AND actor_user_id = $1 AND subject_id = $1 AND data = jsonb_build_object('change', $2::text)`, user, change); got != n {
				t.Fatalf("%s: %s facts = %d, want %d", when, change, got, n)
			}
		}
		if h.auditCount("user.contact.changed") != verified+retired {
			t.Fatalf("%s: a contact fact names another user or shape", when)
		}
	}
	h.signInWith("audited-subject", map[string]any{})
	want("no address and no contact", 0, 0)
	h.signInWith("audited-subject", verifiedEmail(contactAddress))
	want("first verified address", 1, 0)
	h.signInWith("audited-subject", verifiedEmail(contactAddress))
	want("same verified address", 1, 0)
	h.signInWith("audited-subject", verifiedEmail(contactOtherAddress))
	want("replaced address", 2, 1)
	h.signInWith("audited-subject", map[string]any{"email": contactOtherAddress, "email_verified": false})
	want("unverified address", 2, 2)
	h.signInWith("audited-subject", map[string]any{})
	want("still no address", 2, 2)
	// An address another actor holds retires the current contact, audited.
	other := h.ordinaryUser("audited-other", "auditor")
	h.signInWith("audited-subject", verifiedEmail(contactAddress))
	want("verified again", 3, 2)
	h.signInWith("audited-other", verifiedEmail(contactAddress))
	if _, ok := h.verifiedContact(other); ok {
		t.Fatal("a colliding address became a contact")
	}
	want("a collision that stores nothing", 3, 2)
}

func TestContactsCarryNoAuthentication(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	user := h.ordinaryUser("contact-owner", "owner")
	h.signInWith("contact-owner", verifiedEmail(contactAddress))
	contact, ok := h.verifiedContact(user)
	if !ok {
		t.Fatal("no contact")
	}
	pool := h.db.ApplicationPool()
	// Request admission locks only an active identity, so a contact never
	// resolves to one.
	if _, err := quotadb.New(pool).LockActiveEmailIdentity(h.ctx, quotadb.LockActiveEmailIdentityParams{EmailIdentityID: contactUUID(contact.ID), UserID: contactUUID(user)}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("identity lock of an OIDC contact = %v, want no row", err)
	}
	// The lifecycle guard counts only active rows, so a contact never keeps a
	// disabled user's authority alive for reinstatement.
	var retained bool
	if err := pool.QueryRow(h.ctx, `SELECT EXISTS(SELECT 1 FROM user_email_identities WHERE user_id=$1 AND state='active')`, user).Scan(&retained); err != nil || retained {
		t.Fatalf("a contact counted as retained authority: %v %v", retained, err)
	}
}

func TestContactCollisionAndHistoricalOwnership(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	first := h.ordinaryUser("holder-subject", "auditor")
	second := h.ordinaryUser("claimant-subject", "auditor")
	h.signInWith("holder-subject", verifiedEmail(contactAddress))
	held, ok := h.verifiedContact(first)
	if !ok {
		t.Fatal("holder has no contact")
	}
	h.signInWith("claimant-subject", verifiedEmail(contactAddress))
	if len(h.contacts(second)) != 0 {
		t.Fatal("a colliding address produced a contact for another actor")
	}
	if now, _ := h.verifiedContact(first); now.ID != held.ID {
		t.Fatal("a colliding sign-in disturbed the holder's contact")
	}
	// Retire the holder's contact: the address stays tied to that actor.
	h.signInWith("holder-subject", nil)
	h.signInWith("claimant-subject", verifiedEmail(contactAddress))
	if len(h.contacts(second)) != 0 {
		t.Fatal("a retired address was reassigned to another actor")
	}
	h.signInWith("holder-subject", verifiedEmail(contactAddress))
	if fresh, ok := h.verifiedContact(first); !ok || fresh.ID == held.ID {
		t.Fatal("the same actor did not get a fresh contact ID for its retired address")
	}
}

// The reserved first Owner with display claims and a colliding
// contact signs in with JIT off, gets no contact, and the other user's
// contact is untouched.
func TestEmergencyOwnerWithCollidingContact(t *testing.T) {
	t.Parallel()
	h := contactHarness(t)
	other := h.ordinaryUser("someone-with-the-address", "auditor")
	h.signInWith("someone-with-the-address", verifiedEmail(contactAddress))
	held, ok := h.verifiedContact(other)
	if !ok {
		t.Fatal("setup contact missing")
	}
	claims := emergencyClaims(emergencyTestSubject, true)
	claims["name"], claims["email"], claims["email_verified"] = "Synthetic Owner", contactAddress, true
	recorder := h.signIn(claims)
	if recorder.Code != http.StatusSeeOther || sessionCookie(recorder) == "" {
		t.Fatalf("emergency first sign-in with a colliding contact = %d", recorder.Code)
	}
	owner := h.protectedOwner()
	if len(h.contacts(owner)) != 0 {
		t.Fatal("the colliding address became the Owner's contact")
	}
	if now, ok := h.verifiedContact(other); !ok || now.ID != held.ID {
		t.Fatal("the other user's contact was disturbed")
	}
	// Without a collision the Owner gets a contact of its own.
	again := emergencyClaims(emergencyTestSubject, true)
	again["email"], again["email_verified"] = contactOtherAddress, true
	if r := h.signIn(again); r.Code != http.StatusSeeOther {
		t.Fatalf("emergency sign-in = %d", r.Code)
	}
	if _, ok := h.verifiedContact(owner); !ok {
		t.Fatal("the emergency Owner got no contact for an available verified address")
	}
}

func contactUUID(id uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: id, Valid: true} }
