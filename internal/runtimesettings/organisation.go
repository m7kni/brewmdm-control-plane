package runtimesettings

import (
	"context"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Organisation is the organisation's name and employee support contact as an
// Owner set them; an empty field is not set and is never shown. It is read by
// the email a person is sent (internal/email/emailtmpl.Contact), by each newly
// issued enrolment profile (its PayloadOrganization) and by ADE profile
// creation, which takes the email and phone as defaults.
type Organisation struct {
	DisplayName  string
	HelpDeskName string
	SupportEmail string
	SupportPhone string
	SupportLink  string
}

func organisationKeys() []string {
	return []string{OrganisationDisplayName.Key(), OrganisationHelpDeskName.Key(), OrganisationSupportEmail.Key(), OrganisationSupportPhone.Key(), OrganisationSupportLink.Key()}
}

// ReadOrganisation reads the five settings from source. An error means the
// source could not answer, and the organisation is then empty.
func ReadOrganisation(ctx context.Context, source Source) (Organisation, error) {
	var organisation Organisation
	for _, field := range []struct {
		setting Setting[string]
		target  *string
	}{
		{OrganisationDisplayName, &organisation.DisplayName},
		{OrganisationHelpDeskName, &organisation.HelpDeskName},
		{OrganisationSupportEmail, &organisation.SupportEmail},
		{OrganisationSupportPhone, &organisation.SupportPhone},
		{OrganisationSupportLink, &organisation.SupportLink},
	} {
		value, err := field.setting.Get(ctx, source)
		if err != nil {
			return Organisation{}, err
		}
		*field.target = value
	}
	return organisation, nil
}

// Organisation reads the organisation through the pool, in one query.
func (s *Store) Organisation(ctx context.Context) (Organisation, error) {
	source, err := s.read(ctx, organisationKeys()...)
	if err != nil {
		return Organisation{}, err
	}
	return ReadOrganisation(ctx, source)
}

// OrganisationInTx is Organisation through the caller's transaction.
func (s *Store) OrganisationInTx(ctx context.Context, tx pgx.Tx) (Organisation, error) {
	source, err := s.ReadInTx(ctx, tx, organisationKeys()...)
	if err != nil {
		return Organisation{}, err
	}
	return ReadOrganisation(ctx, source)
}

// validOrganisationText accepts printable single-line text, so a name cannot
// carry a line break, a control character or a text direction override.
func validOrganisationText(value string) bool {
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !unicode.IsPrint(character) {
			return false
		}
	}
	return true
}

// supportEmailPattern is a plain mailbox: no quoting, no display name and
// nothing that has a meaning of its own in a mailto link.
var supportEmailPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+'-]*@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

func validSupportEmail(value string) bool {
	if !supportEmailPattern.MatchString(value) {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Name == "" && address.Address == value
}

var supportPhonePattern = regexp.MustCompile(`^\+?[0-9(][0-9 ().-]*[0-9]( ?(x|ext\.?) ?[0-9]+)?$`)

func validSupportPhone(value string) bool { return supportPhonePattern.MatchString(value) }

func validSupportLink(value string) bool {
	for _, character := range value {
		if character <= ' ' || character > '~' || strings.ContainsRune("\"<>\\^`{|}", character) {
			return false
		}
	}
	link, err := url.Parse(value)
	return err == nil && strings.HasPrefix(value, "https://") && link.Scheme == "https" && link.Hostname() != "" && link.User == nil
}
