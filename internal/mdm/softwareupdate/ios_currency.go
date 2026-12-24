package softwareupdate

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReadCurrentIOSCatalogue returns the iOS releases of the snapshot the daily
// poller last accepted, by the rule the enforce-latest reads use: only when the
// latest reserved poll succeeded, and only while the snapshot is no older than
// maxAge at now. A poller that stalled (no attempt at all, so nothing failed)
// leaves a catalogue that no longer lists the newest releases and would lower
// the floor, so an old snapshot is no reference. An absent, failed-since, stale
// or unparseable snapshot is nil, never an error: an OS currency verdict then
// has no reference and stays unknown.
func ReadCurrentIOSCatalogue(ctx context.Context, tx pgx.Tx, now time.Time, maxAge time.Duration) (*Catalogue, error) {
	return readCurrentCurrencyCatalogue(ctx, tx, now, maxAge, ParseIOSCatalogue)
}

// ReadCurrentMacOSCurrencyCatalogue is ReadCurrentIOSCatalogue for the macOS
// releases of the same snapshot: only a current, successful snapshot no older
// than maxAge at now, and nil (never an error) for anything less. It is the
// age-bound read OS currency needs; ReadCurrentMacOSCatalogue, which the ADE
// minimum reads, is unchanged.
func ReadCurrentMacOSCurrencyCatalogue(ctx context.Context, tx pgx.Tx, now time.Time, maxAge time.Duration) (*Catalogue, error) {
	return readCurrentCurrencyCatalogue(ctx, tx, now, maxAge, ParseCatalogue)
}

func readCurrentCurrencyCatalogue(ctx context.Context, tx pgx.Tx, now time.Time, maxAge time.Duration, parse func([]byte) (Catalogue, error)) (*Catalogue, error) {
	if maxAge <= 0 || now.IsZero() {
		return nil, nil
	}
	var body []byte
	var fetched time.Time
	var lastError *string
	var current bool
	err := tx.QueryRow(ctx, `SELECT snapshot.body,snapshot.fetched_at,state.last_error_code,COALESCE(state.last_success_at>=state.last_attempt_at,false) FROM mdm_software_update_catalogue_state state JOIN mdm_software_update_catalogue_snapshots snapshot ON snapshot.id=state.current_snapshot_id WHERE state.singleton`).Scan(&body, &fetched, &lastError, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// After a clock correction the snapshot can postdate this evaluation.
	// Like future device observations it cannot establish compliance yet.
	if lastError != nil || !current || fetched.After(now) || now.Sub(fetched) > maxAge {
		return nil, nil
	}
	catalogue, parseErr := parse(body)
	if parseErr != nil {
		return nil, nil
	}
	catalogue.fetchedAt = fetched.UTC()
	return &catalogue, nil
}

// IOSCurrencyFloor is the oldest OS version a device of this product type
// (for example iPhone15,2) may run and still be current: the highest ordinary
// (non-supplemental) public or managed release that lists the product type and
// was first posted at least delayDays before today (UTC) and has not expired.
// It reports false when no release qualifies or an input is missing: no floor
// is ever invented, and a device whose hardware no catalogue release supports
// has no floor at all.
func IOSCurrencyFloor(catalogue Catalogue, productType string, delayDays int, now time.Time) (string, bool) {
	floor, _ := catalogue.CurrencyFloorForReport("iOS", productType, delayDays, now, "")
	return floor, floor != ""
}

// MacCurrencyFloor is the oldest macOS version a Mac with this software-update
// device identifier (the catalogue's SupportedDevices value, for example
// J274AP, which the Mac reports as the softwareupdate.device-id status item)
// may run and still be current: the highest ordinary (non-supplemental) public
// or managed macOS release that lists the identifier, was first posted at
// least delayDays before today (UTC) and has not expired. It applies the same
// rule as IOSCurrencyFloor to the macOS releases and reports false when no
// release qualifies or an input is missing: no floor is ever invented.
func MacCurrencyFloor(catalogue Catalogue, deviceID string, delayDays int, now time.Time) (string, bool) {
	floor, _ := catalogue.CurrencyFloorForReport("macOS", deviceID, delayDays, now, "")
	return floor, floor != ""
}

// CurrencyFloorForReport returns the current floor and when the earliest
// still-offered release above reportedVersion became required under this
// accepted snapshot and delay. It cannot time a failure under a previous
// snapshot. An empty or unreadable reportedVersion yields no failure time.
func (catalogue Catalogue) CurrencyFloorForReport(family, productType string, delayDays int, now time.Time, reportedVersion string) (string, time.Time) {
	if catalogue.ParserVersion != 1 || productType == "" || delayDays < 0 || now.IsZero() {
		return "", time.Time{}
	}
	utc := now.UTC()
	today := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
	cutoff := today.AddDate(0, 0, -delayDays)
	floor := ""
	var first time.Time
	for _, release := range catalogue.Releases {
		if release.OSFamily != family || release.ProductVersionExtra != nil || release.PrerequisiteBuild != nil {
			continue
		}
		var firstEligible time.Time
		for _, source := range release.Sources {
			if source.SourceSet != "public" && source.SourceSet != "managed" {
				continue
			}
			posting, err := parseDate(source.PostingDate)
			expiry, expiryErr := parseDate(source.ExpirationDate)
			// A source Apple has stopped offering (today is on or after its
			// expiry) is no floor, as in the enforce-latest reads.
			if err != nil || expiryErr != nil || posting.After(cutoff) || !today.Before(expiry) {
				continue
			}
			if slices.Contains(source.SupportedDevices, productType) {
				eligible := posting.AddDate(0, 0, delayDays)
				if firstEligible.IsZero() || eligible.Before(firstEligible) {
					firstEligible = eligible
				}
			}
		}
		if firstEligible.IsZero() {
			continue
		}
		if floor == "" {
			floor = release.ProductVersion
		} else if order, err := compareVersions(release.ProductVersion, floor); err == nil && order > 0 {
			floor = release.ProductVersion
		}
		if reportedVersion != "" {
			if order, err := compareVersions(release.ProductVersion, reportedVersion); err == nil && order > 0 && (first.IsZero() || firstEligible.Before(first)) {
				first = firstEligible
			}
		}
	}
	if !first.IsZero() {
		switch {
		case catalogue.fetchedAt.IsZero() || catalogue.fetchedAt.After(now):
			first = now
		case catalogue.fetchedAt.After(first):
			first = catalogue.fetchedAt
		}
	}
	return floor, first
}

// VersionAtLeast reports whether version is the floor or newer. An unreadable
// version is an error, never a pass.
func VersionAtLeast(version, floor string) (bool, error) {
	order, err := compareVersions(version, floor)
	if err != nil {
		return false, err
	}
	return order >= 0, nil
}
