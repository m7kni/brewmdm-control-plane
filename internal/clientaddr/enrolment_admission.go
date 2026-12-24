package clientaddr

import (
	_ "embed"
	"encoding/json"
	"net/netip"
	"time"
)

//go:embed enrolment-admission-limits.v1.json
var enrolmentAdmissionJSON []byte

// Allowance is how many attempts each known client address has in one window,
// how many the IPv6 addresses of one site have between them, and how many the
// clients without a known address have between them.
type Allowance struct {
	PerAddress       int `json:"perAddress"`
	PerSite          int `json:"perSite"`
	UnknownAddresses int `json:"unknownAddresses"`
}

func (a Allowance) valid() bool {
	return a.PerAddress > 0 && a.PerSite >= a.PerAddress && a.UnknownAddresses >= a.PerSite
}

// EnrolmentAdmission holds the bounds of enrolment-admission-limits.v1.json for
// enrolment requests that arrive before their sender is known.
type EnrolmentAdmission struct {
	FormatVersion         int       `json:"formatVersion"`
	WindowSeconds         int       `json:"windowSeconds"`
	TrackedAddresses      int       `json:"trackedAddresses"`
	ACMERequests          Allowance `json:"acmeRequests"`
	ACMEAccounts          Allowance `json:"acmeAccounts"`
	ACMEOrders            Allowance `json:"acmeOrders"`
	AccountDrivenRequests Allowance `json:"accountDrivenRequests"`
	AccountDrivenStarts   Allowance `json:"accountDrivenStarts"`
	// The server-wide bounds are counted in the database, so they hold across
	// restarts and replicas. They sit well above any one allowance.
	AccountDrivenServerStarts int `json:"accountDrivenServerStarts"`
	AccountDrivenServerActive int `json:"accountDrivenServerActive"`
}

// EnrolmentLimits is enrolment-admission-limits.v1.json.
var EnrolmentLimits = func() EnrolmentAdmission {
	var limits EnrolmentAdmission
	if json.Unmarshal(enrolmentAdmissionJSON, &limits) != nil || limits.FormatVersion != 1 || limits.WindowSeconds <= 0 || limits.TrackedAddresses <= 0 ||
		!limits.ACMERequests.valid() || !limits.ACMEAccounts.valid() || !limits.ACMEOrders.valid() ||
		!limits.AccountDrivenRequests.valid() || !limits.AccountDrivenStarts.valid() ||
		limits.AccountDrivenServerStarts <= limits.AccountDrivenStarts.UnknownAddresses || limits.AccountDrivenServerActive <= limits.AccountDrivenServerStarts {
		panic("invalid embedded enrolment admission limits")
	}
	return limits
}()

// Budget counts attempts by client address, and by site for IPv6, where one
// subscriber can hold many addresses. Clients whose address the server cannot
// know share one count, which never touches a known address.
type Budget struct{ address, site, unknown *Limiter }

// NewBudget starts a budget in the window of the enrolment limits.
func NewBudget(allowance Allowance) *Budget {
	return &Budget{
		address: NewLimiter(allowance.PerAddress, EnrolmentLimits.WindowSeconds, EnrolmentLimits.TrackedAddresses),
		site:    NewLimiter(allowance.PerSite, EnrolmentLimits.WindowSeconds, EnrolmentLimits.TrackedAddresses),
		unknown: NewLimiter(allowance.UnknownAddresses, EnrolmentLimits.WindowSeconds, 1),
	}
}

// Take counts one attempt from a request's remote address. It answers how long
// to wait when the allowance is spent.
func (b *Budget) Take(remote string, now time.Time) (time.Duration, bool) {
	source, known := Public(remote)
	if !known {
		return b.unknown.Take("", now)
	}
	wait, admitted := b.address.Take(Key(source), now)
	if admitted && source.Is6() {
		wait, admitted = b.site.Take(siteKey(source), now)
	}
	return wait, admitted
}

// siteKey groups IPv6 by the /56 a provider commonly gives one site.
func siteKey(source netip.Addr) string {
	prefix, _ := source.WithZone("").Prefix(56)
	return prefix.String()
}
