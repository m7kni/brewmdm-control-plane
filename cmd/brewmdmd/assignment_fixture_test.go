package main

// These single statements also work in the runtime fixtures' SQL batches.
// Let the database choose an assignment ID independent of the person's ID.
const insertFixtureAssignment = `WITH person AS (
	INSERT INTO users(id,state) VALUES($1,'active') RETURNING id
) INSERT INTO access_assignments(user_id,role,role_source,limited)
SELECT id,$2,'local',false FROM person`

const insertReceiptOwner = `WITH person AS (
	INSERT INTO users(id,state) VALUES('11111111-1111-4111-8111-111111111111','active') RETURNING id
) INSERT INTO access_assignments(user_id,role,role_source,limited)
SELECT id,'owner','local',false FROM person`
