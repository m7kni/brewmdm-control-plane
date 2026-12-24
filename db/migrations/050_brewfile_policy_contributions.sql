-- brewmdm-migration: 050
-- from-digest: d1768852814f585286b8eb73569f72bf3d7ba3953106674d6ed21cdc0be7b206
-- to-digest: 03e240a7848669b29ce5fbff4f21a57ab7ac2b1027a04154982619606c279f24
-- A draft is not evidence of the declarations last published into policy.
-- Keep that source and its authoring revision beside the signed publication.
CREATE TABLE brewfile_policy_contributions (
    brewfile_id uuid PRIMARY KEY REFERENCES brewfiles (id) ON DELETE CASCADE,
    source bytea NOT NULL CHECK (octet_length(source) > 0),
    -- NULL is unknown publication mode, never the default additive mode.
    authoritative boolean,
    configuration_revision bigint NOT NULL CHECK (configuration_revision > 0),
    policy_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    target_group_id uuid,
    target_group_revision bigint,
    target_group_priority integer,
    target_device_id uuid,
    CHECK ((target_group_id IS NULL) = (target_group_revision IS NULL)),
    CHECK ((target_group_id IS NULL) = (target_group_priority IS NULL)),
    CHECK (target_group_id IS NULL OR target_device_id IS NULL)
);
REVOKE ALL ON brewfile_policy_contributions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON brewfile_policy_contributions TO brewmdm_app;
