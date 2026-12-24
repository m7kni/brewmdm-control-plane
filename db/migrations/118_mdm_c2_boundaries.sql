-- brewmdm-migration: 118
-- from-digest: ab03977595b3a525fd52f68c05f39d4811a97fa92ee31f2f98898c088fb0e385
-- to-digest: bbeaa67b8ef53cfc09b220299e741a46b01e37f7a0f8ff96d159e2289f827a49

-- C2 trust boundaries. Existing reports/history are deliberately not backfilled.
-- The forward migration is assembled only after the accepted predecessor ledger.
CREATE TABLE mdm_c2_status_first_receipts (
    report_id uuid PRIMARY KEY REFERENCES mdm_declaration_status_reports(id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    authentication_generation uuid,
    report_digest bytea NOT NULL CHECK (octet_length(report_digest)=32),
    first_received_at timestamptz NOT NULL,
    signer_sha256 bytea NOT NULL CHECK (octet_length(signer_sha256)=32),
    wire_sha256 bytea NOT NULL CHECK (octet_length(wire_sha256)=32),
    canonical_sha256 bytea NOT NULL CHECK (octet_length(canonical_sha256)=32),
    parser_version text NOT NULL CHECK (parser_version='brewmdm.c2-status-wire/v1'),
    wire_disposition text NOT NULL CHECK (wire_disposition IN (
        'complete','invalid-wire','ambiguous-wire','incomplete-report','invalid-errors',
        'declaration-error','ambiguous-declarations','incomplete-declarations','invalid-declaration')),
    dropped_tally bigint NOT NULL CHECK (dropped_tally>=0),
    disposition text NOT NULL CHECK (disposition IN (
        'complete','invalid-wire','ambiguous-wire','incomplete-report','invalid-errors',
        'declaration-error','ambiguous-declarations','incomplete-declarations',
        'invalid-declaration','dropped-projection','unattributed','unsupported-channel')),
    declarations jsonb,
    CHECK ((disposition='complete')=(declarations IS NOT NULL)),
    CHECK (declarations IS NULL OR jsonb_typeof(declarations)='object'),
    CHECK (disposition<>'complete' OR (authentication_generation IS NOT NULL
        AND authentication_generation<>'00000000-0000-0000-0000-000000000000'::uuid
        AND wire_disposition='complete' AND dropped_tally=0))
);

-- Redundant identity columns are witnesses, never caller-selected substitutes
-- for the report's immutable producer fields or its enrolled channel.
CREATE FUNCTION validate_mdm_c2_status_first_receipt() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM mdm_declaration_status_reports report
        JOIN mdm_enrolments enrolment ON enrolment.id=report.enrolment_id
        WHERE report.id=NEW.report_id AND report.enrolment_id=NEW.enrolment_id
          AND report.xmin=pg_current_xact_id()::xid
          AND enrolment.device_channel_id=NEW.device_channel_id
          AND report.authentication_generation IS NOT DISTINCT FROM NEW.authentication_generation
          AND report.report_digest=NEW.report_digest AND report.received_at=NEW.first_received_at
    ) THEN
        RAISE EXCEPTION 'C2 first receipt provenance mismatch' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_c2_status_first_receipt_provenance
BEFORE INSERT ON mdm_c2_status_first_receipts
FOR EACH ROW EXECUTE FUNCTION validate_mdm_c2_status_first_receipt();

REVOKE ALL ON mdm_c2_status_first_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_c2_status_first_receipts TO brewmdm_app;
REVOKE ALL ON FUNCTION validate_mdm_c2_status_first_receipt() FROM PUBLIC;
