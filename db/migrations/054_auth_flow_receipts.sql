-- brewmdm-migration: 054
-- from-digest: 0e0a1713304cdbed2678c199fea280c5bf3c934af73a7228bb855c3b5c70d789
-- to-digest: e42e64cdf9073d766bcf87484c15567318b215ef5f09ea690d166c62affb31fa
-- Dormant deny-only accounting. No runtime role can use these relations.
CREATE TABLE auth_flow_attempts (
    id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity(instance_id) ON DELETE RESTRICT,
    operation text NOT NULL CHECK (operation = 'magic-confirm'),
    effect_contract text NOT NULL CHECK (effect_contract = 'admission-only'),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    created_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL CHECK (deadline_at > created_at AND isfinite(deadline_at)),
    state text NOT NULL CHECK (state IN ('claimed', 'refused', 'failed', 'abandoned')),
    terminal_at timestamptz,
    reason text,
    UNIQUE (id, operation, effect_contract),
    CHECK (isfinite(created_at)),
    CHECK (state <> 'abandoned' OR terminal_at >= deadline_at),
    CHECK ((state = 'claimed' AND terminal_at IS NULL AND reason IS NULL) OR
           (terminal_at IS NOT NULL AND terminal_at >= created_at AND isfinite(terminal_at) AND
            ((state = 'refused' AND reason IN ('unavailable', 'expired')) OR
             (state = 'failed' AND reason = 'dependency') OR
             (state = 'abandoned' AND reason = 'deadline')) AND reason IS NOT NULL))
);
CREATE INDEX auth_flow_attempts_expired ON auth_flow_attempts(deadline_at, id) WHERE state = 'claimed';
CREATE TABLE auth_flow_charges (
    attempt_id uuid PRIMARY KEY REFERENCES auth_flow_attempts(id) ON DELETE RESTRICT,
    budget_class text NOT NULL CHECK (budget_class = 'tenant-email-confirm'),
    charged_units smallint NOT NULL CHECK (charged_units = 1),
    charged_at timestamptz NOT NULL,
    policy_digest bytea NOT NULL CHECK (octet_length(policy_digest) = 32)
);
CREATE TABLE auth_flow_events (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL REFERENCES auth_flow_attempts(id) ON DELETE RESTRICT,
    transition text NOT NULL,
    reason text NOT NULL,
    occurred_at timestamptz NOT NULL,
    UNIQUE (attempt_id, transition),
    CHECK ((transition = 'admitted' AND reason = 'charged') OR
           (transition = 'refused' AND reason IN ('unavailable', 'expired')) OR
           (transition = 'failed' AND reason = 'dependency') OR
           (transition = 'abandoned' AND reason = 'deadline'))
);
CREATE UNIQUE INDEX auth_flow_events_one_terminal ON auth_flow_events(attempt_id) WHERE transition <> 'admitted';

CREATE FUNCTION auth_flow_guard_attempt() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'claimed' THEN
            RAISE EXCEPTION 'receipt must start claimed' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'receipt removal forbidden' USING ERRCODE = '23514';
    END IF;
    IF (NEW.id, NEW.instance_id, NEW.operation, NEW.effect_contract, NEW.request_fingerprint,
        NEW.created_at, NEW.deadline_at) IS DISTINCT FROM
       (OLD.id, OLD.instance_id, OLD.operation, OLD.effect_contract, OLD.request_fingerprint,
        OLD.created_at, OLD.deadline_at) OR OLD.state <> 'claimed' OR NEW.state = 'claimed' THEN
        RAISE EXCEPTION 'receipt transition forbidden' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER auth_flow_attempt_guard BEFORE INSERT OR UPDATE OR DELETE ON auth_flow_attempts
FOR EACH ROW EXECUTE FUNCTION auth_flow_guard_attempt();

CREATE FUNCTION auth_flow_reject_mutation() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'receipt history is immutable' USING ERRCODE = '23514';
END $$;
CREATE TRIGGER auth_flow_charge_immutable BEFORE UPDATE OR DELETE ON auth_flow_charges
FOR EACH ROW EXECUTE FUNCTION auth_flow_reject_mutation();
CREATE TRIGGER auth_flow_event_immutable BEFORE UPDATE OR DELETE ON auth_flow_events
FOR EACH ROW EXECUTE FUNCTION auth_flow_reject_mutation();
CREATE TRIGGER auth_flow_attempt_no_truncate BEFORE TRUNCATE ON auth_flow_attempts
FOR EACH STATEMENT EXECUTE FUNCTION auth_flow_reject_mutation();
CREATE TRIGGER auth_flow_charge_no_truncate BEFORE TRUNCATE ON auth_flow_charges
FOR EACH STATEMENT EXECUTE FUNCTION auth_flow_reject_mutation();
CREATE TRIGGER auth_flow_event_no_truncate BEFORE TRUNCATE ON auth_flow_events
FOR EACH STATEMENT EXECUTE FUNCTION auth_flow_reject_mutation();

-- Deferred graph equality is custody only, not proof of an earlier quota debit.
CREATE FUNCTION auth_flow_check_graph() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
DECLARE
    wanted uuid;
    attempt public.auth_flow_attempts%ROWTYPE;
BEGIN
    IF TG_TABLE_NAME = 'auth_flow_attempts' THEN wanted := NEW.id;
    ELSE wanted := NEW.attempt_id;
    END IF;
    SELECT * INTO STRICT attempt FROM public.auth_flow_attempts WHERE id = wanted;
    IF NOT EXISTS (SELECT 1 FROM public.auth_flow_charges
                   WHERE attempt_id = wanted AND charged_at = attempt.created_at) OR
       NOT EXISTS (SELECT 1 FROM public.auth_flow_events WHERE attempt_id = wanted
                   AND transition = 'admitted' AND reason = 'charged' AND occurred_at = attempt.created_at) OR
       (attempt.state = 'claimed' AND EXISTS (SELECT 1 FROM public.auth_flow_events
                   WHERE attempt_id = wanted AND transition <> 'admitted')) OR
       (attempt.state <> 'claimed' AND NOT EXISTS (SELECT 1 FROM public.auth_flow_events
                   WHERE attempt_id = wanted AND transition = attempt.state
                     AND reason = attempt.reason AND occurred_at = attempt.terminal_at)) THEN
        RAISE EXCEPTION 'receipt graph mismatch' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER auth_flow_attempt_graph AFTER INSERT OR UPDATE ON auth_flow_attempts
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION auth_flow_check_graph();
CREATE CONSTRAINT TRIGGER auth_flow_charge_graph AFTER INSERT ON auth_flow_charges
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION auth_flow_check_graph();
CREATE CONSTRAINT TRIGGER auth_flow_event_graph AFTER INSERT ON auth_flow_events
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION auth_flow_check_graph();

REVOKE ALL ON auth_flow_attempts, auth_flow_charges, auth_flow_events
FROM PUBLIC, brewmdm_app, brewmdm_delivery, brewmdm_mdm_assets;
REVOKE ALL ON FUNCTION auth_flow_guard_attempt(), auth_flow_reject_mutation(), auth_flow_check_graph()
FROM PUBLIC, brewmdm_app, brewmdm_delivery, brewmdm_mdm_assets;
