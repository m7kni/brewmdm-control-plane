-- Fleet-scale campaigns coordinate immutable endpoint snapshots above the
-- existing bounded operation model. Endpoints continue to see OperationV1.
CREATE TABLE operation_campaigns (
    id uuid PRIMARY KEY,
    creator_user_id uuid NOT NULL REFERENCES users (id),
    command_kind text NOT NULL CHECK (command_kind IN (
        'homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall'
    )),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    target_snapshot_digest bytea NOT NULL CHECK (octet_length(target_snapshot_digest) = 32),
    target_snapshot_json bytea NOT NULL,
    state text NOT NULL CHECK (state IN (
        'active', 'awaiting-promotion', 'halted', 'completed', 'cancelled'
    )),
    current_stage bigint NOT NULL CHECK (current_stage > 0),
    stage_count bigint NOT NULL CHECK (stage_count > 0),
    automatic_halt_failure_ratio_basis_points bigint NOT NULL CHECK (
        automatic_halt_failure_ratio_basis_points > 0
    ),
    staged_ratio_basis_points_denominator bigint NOT NULL CHECK (
        staged_ratio_basis_points_denominator > automatic_halt_failure_ratio_basis_points
    ),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (current_stage <= stage_count),
    CHECK (updated_at >= created_at),
    CHECK (
        (command_kind IN ('homebrew-install', 'homebrew-upgrade') AND package_kind = 'formula')
        OR command_kind = 'homebrew-uninstall'
    )
);

CREATE TABLE operation_campaign_stages (
    campaign_id uuid NOT NULL REFERENCES operation_campaigns (id) ON DELETE CASCADE,
    stage_number bigint NOT NULL CHECK (stage_number > 0),
    cumulative_basis_points bigint NOT NULL CHECK (cumulative_basis_points > 0),
    start_target_ordinal bigint NOT NULL CHECK (start_target_ordinal >= 0),
    end_target_ordinal bigint NOT NULL CHECK (end_target_ordinal > start_target_ordinal),
    promoted_at timestamptz,
    PRIMARY KEY (campaign_id, stage_number),
    UNIQUE (campaign_id, cumulative_basis_points),
    UNIQUE (campaign_id, start_target_ordinal),
    UNIQUE (campaign_id, end_target_ordinal),
    CHECK ((stage_number = 1) = (start_target_ordinal = 0)),
    CHECK (stage_number <> 1 OR promoted_at IS NOT NULL)
);

CREATE TABLE operation_campaign_targets (
    campaign_id uuid NOT NULL REFERENCES operation_campaigns (id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    target_ordinal bigint NOT NULL CHECK (target_ordinal >= 0),
    stage_number bigint NOT NULL CHECK (stage_number > 0),
    PRIMARY KEY (campaign_id, endpoint_id),
    UNIQUE (campaign_id, target_ordinal),
    FOREIGN KEY (campaign_id, stage_number)
        REFERENCES operation_campaign_stages (campaign_id, stage_number)
);

CREATE TABLE operation_campaign_children (
    campaign_id uuid NOT NULL REFERENCES operation_campaigns (id) ON DELETE CASCADE,
    stage_number bigint NOT NULL CHECK (stage_number > 0),
    batch_number bigint NOT NULL CHECK (batch_number > 0),
    operation_id uuid NOT NULL UNIQUE REFERENCES operations (id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (campaign_id, stage_number, batch_number),
    FOREIGN KEY (campaign_id, stage_number)
        REFERENCES operation_campaign_stages (campaign_id, stage_number)
);

CREATE TABLE operation_campaign_group_provenance (
    campaign_id uuid PRIMARY KEY REFERENCES operation_campaigns (id) ON DELETE CASCADE,
    group_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    name_snapshot text NOT NULL CHECK (length(name_snapshot) > 0),
    membership_digest bytea NOT NULL,
    membership_count bigint NOT NULL CHECK (membership_count > 0),
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision)
);

CREATE TABLE operation_campaign_mutation_receipts (
    idempotency_digest bytea PRIMARY KEY,
    request_fingerprint bytea NOT NULL,
    action text NOT NULL CHECK (action IN ('create', 'promote', 'cancel')),
    campaign_id uuid NOT NULL REFERENCES operation_campaigns (id),
    resulting_state text NOT NULL CHECK (resulting_state IN (
        'active', 'awaiting-promotion', 'halted', 'completed', 'cancelled'
    )),
    resulting_stage bigint NOT NULL CHECK (resulting_stage > 0),
    created_at timestamptz NOT NULL
);

CREATE INDEX operation_campaign_targets_stage_idx
    ON operation_campaign_targets (campaign_id, stage_number, target_ordinal);

CREATE INDEX operation_campaign_children_operation_idx
    ON operation_campaign_children (operation_id, campaign_id, stage_number);

-- A terminal child target reconciles its owning campaign in the same commit.
-- The threshold and denominator are persisted from generated protocol limits;
-- SQL deliberately owns no campaign numeric fallback.
CREATE FUNCTION reconcile_operation_campaign_after_target_terminal()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    owning_campaign uuid;
    owning_stage bigint;
    campaign_state text;
    campaign_current_stage bigint;
    campaign_stage_count bigint;
    halt_ratio bigint;
    ratio_denominator bigint;
    failure_count bigint;
    eligible_terminal_count bigint;
    active_count bigint;
BEGIN
    IF NEW.state NOT IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
       OR OLD.state = NEW.state THEN
        RETURN NEW;
    END IF;

    SELECT child.campaign_id, child.stage_number
      INTO owning_campaign, owning_stage
      FROM operation_campaign_children AS child
     WHERE child.operation_id = NEW.operation_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT state, current_stage, stage_count,
           automatic_halt_failure_ratio_basis_points,
           staged_ratio_basis_points_denominator
      INTO campaign_state, campaign_current_stage, campaign_stage_count,
           halt_ratio, ratio_denominator
      FROM operation_campaigns
     WHERE id = owning_campaign
     FOR UPDATE;

    IF campaign_state <> 'active' OR owning_stage <> campaign_current_stage THEN
        RETURN NEW;
    END IF;

    SELECT
        count(*) FILTER (WHERE target.state IN ('failed', 'expired', 'target-authority-revoked')),
        count(*) FILTER (WHERE target.state IN ('succeeded', 'failed', 'expired', 'target-authority-revoked')),
        count(*) FILTER (WHERE target.state IN ('queued', 'offered', 'acknowledged', 'running'))
      INTO failure_count, eligible_terminal_count, active_count
      FROM operation_campaign_children AS child
      JOIN operation_targets AS target ON target.operation_id = child.operation_id
     WHERE child.campaign_id = owning_campaign
       AND child.stage_number = campaign_current_stage;

    IF eligible_terminal_count > 0
       AND failure_count * ratio_denominator >= eligible_terminal_count * halt_ratio THEN
        UPDATE operation_campaigns
           SET state = 'halted', updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    ELSIF active_count = 0 THEN
        UPDATE operation_campaigns
           SET state = CASE
                   WHEN campaign_current_stage = campaign_stage_count THEN 'completed'
                   ELSE 'awaiting-promotion'
               END,
               updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER operation_campaign_target_terminal_reconcile
AFTER UPDATE OF state ON operation_targets
FOR EACH ROW
EXECUTE FUNCTION reconcile_operation_campaign_after_target_terminal();

REVOKE ALL ON operation_campaigns, operation_campaign_stages,
    operation_campaign_targets, operation_campaign_children,
    operation_campaign_group_provenance, operation_campaign_mutation_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (state, current_stage, updated_at) ON operation_campaigns TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (promoted_at) ON operation_campaign_stages TO brewmdm_app;
GRANT SELECT, INSERT ON operation_campaign_targets, operation_campaign_children,
    operation_campaign_group_provenance, operation_campaign_mutation_receipts TO brewmdm_app;
