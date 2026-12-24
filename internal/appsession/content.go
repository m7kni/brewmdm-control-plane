package appsession

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Compliance judges one enrolment in the caller's transaction.
type Compliance interface {
	EnrolmentCompliance(ctx context.Context, tx pgx.Tx, now time.Time, enrolment uuid.UUID) (posture.Verdict, map[string]string, bool, error)
}

// Content is what the app reads for its own device. Every read resolves the
// session in the same transaction and takes no device identifier.
type Content struct {
	sessions   *Service
	settings   *runtimesettings.Store
	compliance Compliance
}

// NewContent builds the app's reads.
func NewContent(sessions *Service, settings *runtimesettings.Store, compliance Compliance) (*Content, error) {
	if sessions == nil || settings == nil || compliance == nil {
		return nil, errors.New("app session, settings and compliance dependencies are required")
	}
	return &Content{sessions: sessions, settings: settings, compliance: compliance}, nil
}

// Caller is the session token and app version a request carries.
type Caller struct{ Token, AppVersion string }

func (c *Content) within(ctx context.Context, caller Caller, read func(pgx.Tx, Identity) error) error {
	err := pgx.BeginFunc(ctx, c.sessions.pool, func(tx pgx.Tx) error {
		identity, err := c.sessions.Resolve(ctx, tx, caller.Token, caller.AppVersion)
		if err != nil {
			return err
		}
		return read(tx, identity)
	})
	if errors.Is(err, ErrUnauthorized) {
		if failed := c.sessions.endRefused(ctx, caller.Token); failed != nil {
			return failed
		}
	}
	return err
}

// The app cannot decode an organisation without a name, so an unset one is its
// own wording for that.
const unnamedOrganisation = "your organisation"

// unwordedRuleNames names the built-in rules that carry no name of their own
// and that the app has no wording for.
var unwordedRuleNames = map[string]string{"restricted-apps": "No restricted apps installed"}

// Organisation is who manages the device and how to get help. The app requires
// the name; any other unset value is left out.
type Organisation struct {
	Name              string `json:"name"`
	SupportText       string `json:"supportText,omitempty"`
	SupportEmail      string `json:"supportEmail,omitempty"`
	SupportPhone      string `json:"supportPhone,omitempty"`
	SupportLink       string `json:"supportLink,omitempty"`
	HelpText          string `json:"helpText,omitempty"`
	PrivacyPolicyLink string `json:"privacyPolicyLink,omitempty"`
}

// Organisation reads the organisation as Settings holds it now.
func (c *Content) Organisation(ctx context.Context, caller Caller) (Organisation, error) {
	var out Organisation
	err := c.within(ctx, caller, func(tx pgx.Tx, _ Identity) error {
		source := c.settings.InTx(tx)
		for _, field := range []struct {
			setting runtimesettings.Setting[string]
			target  *string
		}{
			{runtimesettings.OrganisationDisplayName, &out.Name},
			{runtimesettings.OrganisationHelpDeskName, &out.SupportText},
			{runtimesettings.OrganisationSupportEmail, &out.SupportEmail},
			{runtimesettings.OrganisationSupportPhone, &out.SupportPhone},
			{runtimesettings.OrganisationSupportLink, &out.SupportLink},
			{runtimesettings.OrganisationHelpText, &out.HelpText},
			{runtimesettings.OrganisationPrivacyPolicyLink, &out.PrivacyPolicyLink},
		} {
			value, err := field.setting.Get(ctx, source)
			if err != nil {
				return err
			}
			*field.target = value
		}
		out.Name = cmp.Or(out.Name, unnamedOrganisation)
		return nil
	})
	return out, err
}

// DeviceSummary is what the server knows of the device. An unknown value is
// left out rather than guessed. On a User Enrolment the server knows only what
// Apple lets such a device report.
type DeviceSummary struct {
	Name          string     `json:"name,omitempty"`
	Model         string     `json:"model,omitempty"`
	OSName        string     `json:"osName,omitempty"`
	OSVersion     string     `json:"osVersion,omitempty"`
	Enrolment     string     `json:"enrolment,omitempty"`
	Supervised    *bool      `json:"supervised,omitempty"`
	LastCheckInAt *time.Time `json:"lastCheckInAt,omitempty"`
}

// DeviceRule is one rule's result.
type DeviceRule struct {
	ID     string     `json:"id"`
	Name   string     `json:"name,omitempty"`
	State  string     `json:"state"`
	Reason string     `json:"reason"`
	DueAt  *time.Time `json:"dueAt,omitempty"`
}

// DeviceCompliance is the posture verdict in the console's own names, except
// that a rule in its grace period is non-compliant with the date it is due.
type DeviceCompliance struct {
	State       string       `json:"state"`
	EvaluatedAt time.Time    `json:"evaluatedAt"`
	Rules       []DeviceRule `json:"rules"`
}

// Device is the session's own device.
type Device struct {
	Device     DeviceSummary    `json:"device"`
	Compliance DeviceCompliance `json:"compliance"`
}

// Device reads the session's device and its compliance.
func (c *Content) Device(ctx context.Context, caller Caller) (Device, error) {
	var out Device
	err := c.within(ctx, caller, func(tx pgx.Tx, identity Identity) error {
		var family, version string
		var name, model *string
		var supervised *bool
		var seen, now time.Time
		if err := tx.QueryRow(ctx, `SELECT COALESCE(d.model_family,''),COALESCE(d.os_version,''),e.supervised,
 GREATEST(e.last_seen_at,conn.last_connect_at),clock_timestamp(),report.device_name,report.model_name,
 CASE WHEN e.enrolment_type='user-enrollment-device' THEN 'account-driven-user'
  WHEN EXISTS (SELECT 1 FROM mdm_certificate_auth_associations a JOIN mdm_issued_profile_identities identity USING (certificate_sha256)
   JOIN mdm_account_driven_issuances issuance USING (challenge_sha256) WHERE a.device_channel_id=e.device_channel_id AND issuance.mode='ADDE') THEN 'account-driven-device'
  WHEN EXISTS (SELECT 1 FROM mdm_ade_enrolment_bridges bridge WHERE bridge.actual_enrolment_id=e.id AND bridge.state='active') THEN 'automated'
  ELSE 'device' END
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 LEFT JOIN mdm_enrolment_connects conn ON conn.enrolment_id=e.id
 LEFT JOIN LATERAL (
  SELECT max(f.value #>> '{}') FILTER (WHERE f.path='DeviceInformation/QueryResponses/DeviceName') AS device_name,
         max(f.value #>> '{}') FILTER (WHERE f.path='DeviceInformation/QueryResponses/ModelName') AS model_name
  FROM mdm_inventory_facts f`+inventory.AcknowledgedInformationJoins+`
  WHERE f.enrolment_id=e.id AND f.request_type='DeviceInformation' AND jsonb_typeof(f.value)='string'
 ) report ON true
 WHERE e.id=$1`, identity.Enrolment).Scan(&family, &version, &supervised, &seen, &now, &name, &model, &out.Device.Enrolment); err != nil {
			return err
		}
		out.Device.OSVersion, out.Device.Supervised = version, supervised
		switch family {
		case "iPad":
			out.Device.OSName = "iPadOS"
		case "iPhone":
			out.Device.OSName = "iOS"
		}
		if name != nil {
			out.Device.Name = strings.TrimSpace(*name)
		}
		if model != nil {
			out.Device.Model = strings.TrimSpace(*model)
		}
		seen = seen.UTC()
		out.Device.LastCheckInAt = &seen

		verdict, names, judged, err := c.compliance.EnrolmentCompliance(ctx, tx, now, identity.Enrolment)
		if err != nil {
			return err
		}
		out.Compliance = DeviceCompliance{State: string(posture.StateUnknown), EvaluatedAt: now.UTC(), Rules: []DeviceRule{}}
		if !judged {
			return nil
		}
		out.Compliance.State, out.Compliance.EvaluatedAt = string(verdict.State), verdict.EvaluatedAt
		for _, rule := range verdict.Rules {
			result := DeviceRule{ID: rule.RuleID, Name: cmp.Or(names[rule.RuleID], unwordedRuleNames[rule.RuleID]), State: string(rule.State), Reason: string(rule.Reason)}
			if rule.Reason == posture.ReasonGracePeriod && rule.GraceEndsAt != nil {
				// The console shows this failure as unknown; the app words a
				// date only on a non-compliant rule.
				due := rule.GraceEndsAt.UTC()
				result.State, result.DueAt = string(posture.RuleNonCompliant), &due
			}
			out.Compliance.Rules = append(out.Compliance.Rules, result)
		}
		return nil
	})
	return out, err
}

// Notices reads the notices sent to the session's device, newest first. The
// oldest are left out when the answer would pass the response bound.
func (c *Content) Notices(ctx context.Context, caller Caller) ([]devicemessage.AppNotice, error) {
	out := []devicemessage.AppNotice{}
	err := c.within(ctx, caller, func(tx pgx.Tx, identity Identity) error {
		notices, err := devicemessage.ListAppNotices(ctx, tx, identity.Enrolment, identity.Generation, limits.NoticesListed)
		if err != nil {
			return err
		}
		// Room for the envelope around the list.
		size := 128
		for _, notice := range notices {
			encoded, err := json.Marshal(notice)
			if err != nil {
				return err
			}
			if size += len(encoded) + 1; size > limits.ResponseMaxBytes {
				break
			}
			out = append(out, notice)
		}
		return nil
	})
	return out, err
}

// ReadNotice records a notice of the session's device as read.
func (c *Content) ReadNotice(ctx context.Context, caller Caller, notice uuid.UUID) error {
	return c.within(ctx, caller, func(tx pgx.Tx, identity Identity) error {
		return devicemessage.ReadAppNotice(ctx, tx, identity.Enrolment, identity.Generation, notice)
	})
}
