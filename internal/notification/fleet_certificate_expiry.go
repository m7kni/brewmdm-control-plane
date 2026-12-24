package notification

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

// fleetCertificateExpirySourceDetails describes the alert the notification
// names, or, when its pass recorded more than one, all of that pass's alerts. A
// group-scoped subscription is told about the ones in its groups.
func (dispatcher *Dispatcher) fleetCertificateExpirySourceDetails(ctx context.Context, id, subscriptionID uuid.UUID) (notificationSourceDetails, error) {
	first, last := certificatePass(id)
	type tally struct {
		count, expired int
		earliest       *time.Time
	}
	var scoped bool
	var all, own tally
	err := dispatcher.pool.QueryRow(ctx, `WITH pass AS (
		SELECT alarm.transition,alarm.expires_at,coalesce(subscription.group_scoped,false) AS group_scoped,
			(NOT coalesce(subscription.group_scoped,false) OR EXISTS (SELECT 1 FROM notification_subscription_groups sg
				JOIN device_groups g ON g.id=sg.group_id
				WHERE sg.subscription_id=subscription.id AND (`+enrolmentInGroup+`alarm.enrolment_id`+enrolmentInGroupEnd+`))) AS own
		FROM mdm_device_certificate_expiry_alarms alarm
		LEFT JOIN notification_subscriptions subscription ON subscription.id=$2
		WHERE alarm.id BETWEEN $1 AND $3)
		SELECT group_scoped,count(*),count(*) FILTER (WHERE transition='expired'),min(expires_at),
			count(*) FILTER (WHERE own),count(*) FILTER (WHERE own AND transition='expired'),min(expires_at) FILTER (WHERE own)
		FROM pass GROUP BY group_scoped`, first, subscriptionID, last).Scan(&scoped, &all.count, &all.expired, &all.earliest, &own.count, &own.expired, &own.earliest)
	if errors.Is(err, pgx.ErrNoRows) {
		return dispatcher.enrolmentChainExpirySourceDetails(ctx, id)
	}
	if err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	shown, where, label := own, "", "Certificates"
	switch {
	case scoped && own.count > 0:
		where, label = " in your groups", "Certificates in your groups"
	case scoped:
		// The groups changed after the notification was queued for them.
		shown, where, label = all, " across your organisation", "Certificates across your organisation"
	}
	link := consoleLink(dispatcher.publicOrigin, routeFleetCertificates)
	if shown.count == 1 {
		transition := "expiring"
		if shown.expired == 1 {
			transition = "expired"
		}
		return notificationSourceDetails{Facts: certificateExpiryFacts(*shown.earliest, transition), Link: link}, nil
	}
	return notificationSourceDetails{
		Title:   fmt.Sprintf("%d device certificates%s need attention", shown.count, where),
		Summary: "Device certificates have reached their warning window or have expired. The certificate report lists them.",
		Facts: []emailtmpl.Fact{
			{Label: label, Value: strconv.Itoa(shown.count)},
			{Label: "Already expired", Value: strconv.Itoa(shown.expired)},
			{Label: "Earliest certificate expiry", Value: emailtmpl.FormatAbsolute(*shown.earliest)},
		},
		Link: link,
	}, nil
}

func certificateExpiryFacts(expiresAt time.Time, transition string) []emailtmpl.Fact {
	condition := "Expiry warning window reached"
	if transition == "expired" {
		condition = "Expired"
	}
	return []emailtmpl.Fact{{Label: "Certificate expiry", Value: emailtmpl.FormatAbsolute(expiresAt)}, {Label: "Condition", Value: condition}}
}

// enrolmentChainExpirySourceDetails describes a certificate above the device
// identities: one in the built-in CA's hierarchy or in the operator's chain.
func (dispatcher *Dispatcher) enrolmentChainExpirySourceDetails(ctx context.Context, id uuid.UUID) (notificationSourceDetails, error) {
	var expiresAt time.Time
	var authority, subject, transition string
	if err := dispatcher.pool.QueryRow(ctx, `SELECT authority,subject,expires_at,transition FROM mdm_enrolment_chain_expiry_alarms WHERE id=$1`, id).Scan(&authority, &subject, &expiresAt, &transition); err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	source := "Built-in enrolment CA"
	if authority == "external" {
		source = "External enrolment CA"
	}
	if subject == "" {
		subject = "No subject"
	}
	return notificationSourceDetails{
		Facts: append([]emailtmpl.Fact{{Label: "Certificate authority", Value: source}, {Label: "Certificate", Value: subject}}, certificateExpiryFacts(expiresAt, transition)...),
		Link:  consoleLink(dispatcher.publicOrigin, routeEnrolmentIssuer),
	}, nil
}
