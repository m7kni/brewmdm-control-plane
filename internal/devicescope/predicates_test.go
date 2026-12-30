package devicescope_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// Pin the SQL fragments independently of the readers' CTEs and bind positions.
func TestMembershipPredicateSQL(t *testing.T) {
	const endpoint = `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.endpoint_id = endpoint.id
	)
)`
	const byID = `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_enrolment_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.enrolment_id = f.device_id
	)
	OR EXISTS (
		SELECT 1 FROM mdm_enrolments AS corr_e
		JOIN mdm_agent_device_correlations AS corr ON corr.device_channel_id = corr_e.device_channel_id
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr_e.id = f.device_id AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
	const byChannel = ` AND (
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_enrolment_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.enrolment_id = e.id
	)
	OR EXISTS (
		SELECT 1 FROM mdm_agent_device_correlations AS corr
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr.device_channel_id = e.device_channel_id AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
	if got := devicescope.EndpointPredicate("endpoint.id"); got != endpoint {
		t.Errorf("endpoint SQL = %q, want %q", got, endpoint)
	}
	if got := devicescope.EnrolmentIDPredicate("f.device_id"); got != byID {
		t.Errorf("enrolment SQL = %q, want %q", got, byID)
	}
	if got := ` AND ` + devicescope.EnrolmentChannelPredicate("e.id", "e.device_channel_id"); got != byChannel {
		t.Errorf("channel SQL = %q, want %q", got, byChannel)
	}
}
