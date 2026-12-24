package runtimesettings

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func accountDrivenMode(key, family string) Setting[string] {
	return Text(Shipped, Metadata{
		Key:   "mdm.accountDriven." + key,
		Group: "account-driven-enrolment", GroupLabel: "Account-driven enrolment",
		Label:       family + " enrolment",
		Description: "Choose User Enrolment for personal devices or Device Enrolment for organisation devices. The Managed Apple Account must match the signed-in user's active directory user name.",
		Scope:       "New account-driven enrolments on " + family,
		Applies:     "On discovery and again before BrewMDM issues a profile. Existing enrolments keep their mode.",
	}, len("BYOD"), func(value string) bool {
		return value == "BYOD" || value == "ADDE" || value == "off"
	}, "BYOD")
}

// AccountDrivenModes keeps the three settings together for discovery, which
// may have to answer without a model-family query.
type AccountDrivenModes struct {
	Mac, IPhone, IPad string
}

// AccountDrivenModes reads a consistent offer from the current transaction,
// or in one pool query when the caller has no open transaction.
func (s *Store) AccountDrivenModes(ctx context.Context, tx pgx.Tx) (AccountDrivenModes, error) {
	keys := []string{accountDrivenMac.Key(), accountDrivenIPhone.Key(), accountDrivenIPad.Key()}
	var values Source
	var err error
	if tx != nil {
		values, err = s.ReadInTx(ctx, tx, keys...)
	} else {
		values, err = s.read(ctx, keys...)
	}
	if err != nil {
		return AccountDrivenModes{}, err
	}
	return readAccountDrivenModes(ctx, values)
}

func readAccountDrivenModes(ctx context.Context, values Source) (AccountDrivenModes, error) {
	var modes AccountDrivenModes
	for _, item := range []struct {
		setting Setting[string]
		dest    *string
	}{{accountDrivenMac, &modes.Mac}, {accountDrivenIPhone, &modes.IPhone}, {accountDrivenIPad, &modes.IPad}} {
		raw, present, err := values.Lookup(ctx, item.setting.Key())
		if err != nil {
			return AccountDrivenModes{}, err
		}
		if !present {
			*item.dest = item.setting.Default()
			continue
		}
		// A corrupt stored choice must not advertise an unintended default.
		value, err := item.setting.decode(raw)
		if err != nil {
			return AccountDrivenModes{}, err
		}
		*item.dest = value
	}
	return modes, nil
}
