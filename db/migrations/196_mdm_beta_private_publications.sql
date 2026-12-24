-- brewmdm-migration: 196
-- from-digest: 6174a8ce0fcdc9d6aa45de62306c59bb83ea700d546a9974a2a04312c3ee2764
-- to-digest: d2e3327448559693795531fcf45f70b6424d93fdb2ef4e8917f6b74b33e61dd0

-- Provisional D31 p31 payload only. No allocation, migration header, backfill or digest.
-- One explicit choice per server/serial. Replace a choice by retiring its ID
-- and inserting a new ID in the same transaction. No choice writer is wired.
CREATE TABLE mdm_beta_publication_choices (
    id uuid PRIMARY KEY,
    server_id text NOT NULL CHECK (server_id <> ''),
    credential_revision uuid NOT NULL,
    serial_number varchar(127) NOT NULL CHECK (serial_number <> ''),
    profile_uuid varchar(255) NOT NULL CHECK (profile_uuid <> ''),
    operating_system text NOT NULL CHECK (operating_system = 'macOS'),
    seeding_period text NOT NULL CHECK (seeding_period <> ''),
    active boolean NOT NULL DEFAULT true,
    lock_marker boolean NOT NULL DEFAULT true CHECK (lock_marker)
);

CREATE UNIQUE INDEX mdm_beta_publication_choices_current
    ON mdm_beta_publication_choices (server_id, serial_number) WHERE active;

-- Immutable sealed records. NULL credential_revision is unproven and cannot
-- qualify for publication. The catalogue writer and reader are out of scope.
CREATE TABLE mdm_beta_publication_material (
    id uuid PRIMARY KEY,
    server_id text NOT NULL CHECK (server_id <> ''),
    credential_revision uuid,
    operating_system text NOT NULL CHECK (operating_system <> ''),
    seeding_period text NOT NULL CHECK (seeding_period <> ''),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    withdrawn_at timestamptz,
    lock_marker boolean NOT NULL DEFAULT true CHECK (lock_marker)
);

CREATE UNIQUE INDEX mdm_beta_publication_material_current
    ON mdm_beta_publication_material (server_id, credential_revision, operating_system, seeding_period)
    WHERE withdrawn_at IS NULL AND credential_revision IS NOT NULL;

-- A dated decision, not an entitlement for a future request. No secret is
-- copied into the publication record, and the app has no read grant on it.
CREATE TABLE mdm_beta_private_publications (
    choice_id uuid NOT NULL REFERENCES mdm_beta_publication_choices (id),
    material_id uuid NOT NULL REFERENCES mdm_beta_publication_material (id),
    assignment_receipt_id uuid NOT NULL,
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (choice_id, material_id)
);

REVOKE ALL ON mdm_beta_publication_choices, mdm_beta_publication_material, mdm_beta_private_publications FROM PUBLIC;
GRANT SELECT ON mdm_beta_publication_choices TO brewmdm_app;
GRANT SELECT (id, server_id, credential_revision, operating_system, seeding_period, withdrawn_at)
    ON mdm_beta_publication_material TO brewmdm_app;
-- Row locks need an UPDATE privilege. Do not grant writes to immutable or
-- sealed fields, or the ability to insert choices or material in this slice.
GRANT UPDATE (lock_marker) ON mdm_beta_publication_choices TO brewmdm_app;
GRANT UPDATE (lock_marker) ON mdm_beta_publication_material TO brewmdm_app;
GRANT INSERT (choice_id, material_id, assignment_receipt_id) ON mdm_beta_private_publications TO brewmdm_app;
