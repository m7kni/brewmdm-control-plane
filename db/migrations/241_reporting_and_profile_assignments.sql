-- brewmdm-migration: 241
-- from-digest: a0b6ab7eee98b382bfb69cee548d6c6026f26febed1e33c20da83db8898423d0
-- to-digest: 42e4f5864b288c875d90f2b5cb7d51fdaec44a90a322db0d60a4692e25f9b160
-- A current reporting scope and at most one latest sample for its title.
-- Replacing the scope clears the sample. This is not inventory or delivery state.
CREATE TABLE mdm_app_reporting (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    item_id uuid NOT NULL REFERENCES mdm_package_catalogue_items(id) ON DELETE CASCADE,
    scope_id uuid NOT NULL UNIQUE,
    binding bytea NOT NULL CHECK (octet_length(binding) = 32),
    issued_at timestamptz NOT NULL,
    sampled_at timestamptz,
    observed_at timestamptz,
    fact text,
    sample_digest bytea CHECK (octet_length(sample_digest) = 32),
    ambiguous boolean NOT NULL DEFAULT false,
    PRIMARY KEY (enrolment_id, item_id),
    CHECK ((sampled_at IS NULL) = (sample_digest IS NULL)),
    CHECK (observed_at IS NULL OR (sampled_at IS NOT NULL AND observed_at <= sampled_at)),
    CHECK (fact IS NULL OR observed_at IS NOT NULL)
);

REVOKE ALL ON mdm_app_reporting FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON mdm_app_reporting TO brewmdm_app;

CREATE TABLE mdm_standing_profile_exclusions (
    assignment_id uuid NOT NULL REFERENCES mdm_layer_assignments(id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES device_groups(id),
    PRIMARY KEY (assignment_id, group_id)
);
CREATE INDEX mdm_standing_profile_exclusions_group_idx ON mdm_standing_profile_exclusions(group_id);
GRANT SELECT, INSERT ON mdm_standing_profile_exclusions TO brewmdm_app;

-- Match either of the two current MDM membership representations.
CREATE FUNCTION mdm_profile_matches_excluded_group(target uuid, exclusions uuid[]) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM device_groups g
        JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
        WHERE g.id=ANY(exclusions) AND m.enrolment_id=target
    ) OR EXISTS (
        SELECT 1 FROM mdm_enrolments e
        JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status IN ('verified','high')
        JOIN device_group_memberships m ON m.endpoint_id=c.agent_device_id
        JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
        WHERE e.id=target AND g.id=ANY(exclusions)
    );
$$;

-- Both arrivals and departures need reevaluation. Reuse the paged standing
-- expansion so the group writer does not lock any enrolment or layer head.
CREATE FUNCTION queue_mdm_standing_profile_exclusion_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO mdm_layer_triggers(kind, assignment_id)
    SELECT 'standing_profile', a.id
    FROM mdm_standing_profile_exclusions x
    JOIN mdm_layer_assignments a ON a.id=x.assignment_id
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
    WHERE x.group_id=NEW.id AND r.state='claim';
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_standing_profile_exclusion_change
AFTER UPDATE OF current_revision ON device_groups
FOR EACH ROW WHEN (OLD.current_revision IS DISTINCT FROM NEW.current_revision)
EXECUTE FUNCTION queue_mdm_standing_profile_exclusion_change();

-- Attribute new library imports only. Existing rows do not establish who saved them.
ALTER TABLE mdm_profiles ADD COLUMN author_user_id uuid REFERENCES users(id);

-- A correlation row's ID is its initial reporting epoch. Only authority
-- transitions set an epoch, so existing rows need no backfill or table rewrite.
ALTER TABLE mdm_agent_device_correlations ADD COLUMN authority_epoch uuid;

CREATE FUNCTION rotate_mdm_correlation_authority_epoch() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    NEW.authority_epoch := gen_random_uuid();
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION rotate_mdm_correlation_authority_epoch() FROM PUBLIC;

CREATE TRIGGER mdm_correlation_authority_epoch
BEFORE UPDATE OF device_channel_id, agent_device_id, status ON mdm_agent_device_correlations
FOR EACH ROW WHEN ((OLD.device_channel_id, OLD.agent_device_id, OLD.status)
                   IS DISTINCT FROM (NEW.device_channel_id, NEW.agent_device_id, NEW.status))
EXECUTE FUNCTION rotate_mdm_correlation_authority_epoch();
