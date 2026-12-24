-- This producer preserves the global status digest/uniqueness contract. Only
-- its INSERT RETURNING branch can mint a first-wire receipt; a conflict is not
-- a second receipt even when the previous global projection was another row.
-- name: InsertMDMDeclarationStatusFirstReport :one
INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
VALUES (
    sqlc.arg(id),sqlc.arg(enrolment_id),sqlc.arg(report)::jsonb,
    sha256(convert_to(sqlc.arg(report)::jsonb::text,'UTF8')),sqlc.narg(authentication_generation)::uuid
)
ON CONFLICT (enrolment_id,report_digest,authentication_generation) DO NOTHING
RETURNING id,enrolment_id,authentication_generation,report_digest,received_at;

-- name: GetMDMDeclarationStatusReportProvenance :one
SELECT id,enrolment_id,authentication_generation,report_digest,received_at
FROM mdm_declaration_status_reports
WHERE id=sqlc.arg(id) AND enrolment_id=sqlc.arg(enrolment_id);

-- name: InsertMDMC2StatusFirstReceipt :exec
INSERT INTO mdm_c2_status_first_receipts (
    report_id,enrolment_id,device_channel_id,authentication_generation,
    report_digest,first_received_at,signer_sha256,wire_sha256,canonical_sha256,
    parser_version,wire_disposition,dropped_tally,disposition,declarations
) VALUES (
    sqlc.arg(report_id),sqlc.arg(enrolment_id),sqlc.arg(device_channel_id),sqlc.narg(authentication_generation),
    sqlc.arg(report_digest),sqlc.arg(first_received_at),sqlc.arg(signer_sha256),sqlc.arg(wire_sha256),sqlc.arg(canonical_sha256),
    sqlc.arg(parser_version),sqlc.arg(wire_disposition),sqlc.arg(dropped_tally),sqlc.arg(disposition),sqlc.narg(declarations)::jsonb
);
