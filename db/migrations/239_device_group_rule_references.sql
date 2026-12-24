-- brewmdm-migration: 239
-- from-digest: 735e7a9c746d3b38b071b8b7708bb13a34a9a77270a7b6420f2f7f4a3795c763
-- to-digest: f681399b0afa34d098b61074d462c9da097a7e153fc23f804415a342604d8387

-- Project current rule dependencies for deletion only. The authoring graph,
-- audit and evaluation still use the validated rule, not this table.
CREATE TABLE public.device_group_rule_references (
    dependent_id uuid NOT NULL REFERENCES public.device_group_rules (group_id) ON DELETE CASCADE,
    source_id uuid NOT NULL,
    PRIMARY KEY (dependent_id, source_id),
    CONSTRAINT device_group_rule_references_source_fk
        FOREIGN KEY (source_id) REFERENCES public.device_groups (id) ON DELETE RESTRICT
);
CREATE INDEX device_group_rule_references_source_idx ON public.device_group_rule_references (source_id);
REVOKE ALL ON public.device_group_rule_references FROM PUBLIC;

CREATE FUNCTION public.sync_device_group_rule_references() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    sources uuid[];
    locked_count bigint;
BEGIN
    sources := ARRAY(
        SELECT DISTINCT (term.value #>> '{}')::uuid
        FROM jsonb_path_query(NEW.rule, '$.**.predicate ? (@.fact == "device_group").value') AS term(value)
    );
    IF cardinality(sources) > 0 THEN
        -- The writer holds the dependent group. Fleet apply locks groups in
        -- ID order. Never wait in the opposite order for a source row: take
        -- the FK row lock now or abort the rule write without a partial edit.
        PERFORM 1 FROM public.device_groups
        WHERE id = ANY(sources) AND current_revision > 0
        ORDER BY id FOR KEY SHARE NOWAIT;
        GET DIAGNOSTICS locked_count = ROW_COUNT;
        IF locked_count <> cardinality(sources) THEN
            RAISE EXCEPTION 'device group reference not found' USING
                ERRCODE = 'foreign_key_violation', CONSTRAINT = 'device_group_rule_references_source_fk';
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        DELETE FROM public.device_group_rule_references WHERE dependent_id = NEW.group_id;
    END IF;
    INSERT INTO public.device_group_rule_references (dependent_id, source_id)
        SELECT NEW.group_id, source.id FROM unnest(sources) AS source(id);
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.sync_device_group_rule_references() FROM PUBLIC;

CREATE TRIGGER device_group_rule_reference_sync
AFTER INSERT OR UPDATE OF rule ON public.device_group_rules
FOR EACH ROW EXECUTE FUNCTION public.sync_device_group_rule_references();

-- The preceding trigger DDL blocks concurrent rule writers through commit.
-- No released writer could save this predicate. Refuse unexpected preexisting
-- rules rather than adopting their dependencies or changing their data.
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM public.device_group_rules
        WHERE jsonb_path_exists(rule, '$.**.predicate ? (@.fact == "device_group")')
    ) THEN
        RAISE EXCEPTION 'cannot install group reference guard over preexisting group references';
    END IF;
END;
$$;
