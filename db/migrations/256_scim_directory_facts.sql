-- brewmdm-migration: 256
-- from-digest: 6890e6c2081f943852af282c790002b8bb41378dd2e7e23ab7528f7ab2461d3c
-- to-digest: efd461cb07c448a024c2670baeccaf06f15b9b488b1b7388c5aa2e124fa870ff
-- Directory facts belong to the SCIM identity, not to console authority. An
-- older record has no known accepted user push time until the next push.
ALTER TABLE scim_identities
    ADD COLUMN department text,
    ADD COLUMN title text,
    ADD COLUMN last_pushed_at timestamptz CHECK (isfinite(last_pushed_at));

-- Pushed group membership does not require a role mapping. Keep the group and
-- member namespace keys and the separate, locally managed mapping intact.
ALTER TABLE scim_groups DROP CONSTRAINT scim_groups_mapping_fkey;

-- Record the exact identity behind new links. Existing links are preserved
-- without attempting to infer their namespace or rewriting their history.
-- This is provenance, not an authority reference: reads must recheck the
-- current identity. A foreign key would take an identity lock from the device
-- and actor transaction, against the identity-before-user lifecycle order.
ALTER TABLE device_directory_assignments
    ADD COLUMN oidc_identity_id uuid
        CHECK (oidc_identity_id IS NULL OR (kind = 'user' AND verified));
