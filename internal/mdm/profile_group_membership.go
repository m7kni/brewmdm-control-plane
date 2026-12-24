package mdm

// ProfileGroupMembershipSQL joins the two current rosters for device group g.
// profile_target supplies the enrolment and, only for a live correlation, the
// agent device. Composition also needs to know which claims came from MDM.
const ProfileGroupMembershipSQL = `
LEFT JOIN device_group_enrolment_memberships mdmMember
 ON mdmMember.group_id=g.id AND mdmMember.revision=g.current_revision AND mdmMember.enrolment_id=profile_target.enrolment_id
LEFT JOIN device_group_memberships agentMember
 ON agentMember.group_id=g.id AND agentMember.revision=g.current_revision AND agentMember.endpoint_id=profile_target.agent_device_id
`

// CurrentProfileGroupMemberSQL tests the roster joins in ProfileGroupMembershipSQL.
const CurrentProfileGroupMemberSQL = `(mdmMember.enrolment_id IS NOT NULL OR agentMember.endpoint_id IS NOT NULL)`
