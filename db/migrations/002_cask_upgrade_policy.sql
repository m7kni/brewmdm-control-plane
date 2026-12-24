-- brewmdm-migration: 002
-- from-digest: d76458755033de26d7f16f64458367932dbd035a9faa794c39631b7002068908
-- to-digest: 6caa7d08ca747796a78665c35ddd4371659983792167cd31b34697cee963fea7
-- Procedural DDL keeps sqlc directory ordering independent of numeric runtime ordering.
-- The command store reads this column through explicit SQL.
DO $$
DECLARE
    previous_constraint name;
BEGIN
    ALTER TABLE operations ADD COLUMN cask_upgrade_policy text;
    SELECT constraints.constraint_name
    INTO previous_constraint
    FROM information_schema.table_constraints AS constraints
    JOIN information_schema.check_constraints AS checks
      ON checks.constraint_name = constraints.constraint_name
     AND checks.constraint_schema = constraints.constraint_schema
    WHERE constraints.table_schema = current_schema()
      AND constraints.table_name = 'operations'
      AND constraints.constraint_type = 'CHECK'
      AND checks.check_clause LIKE '%homebrew-install%'
      AND checks.check_clause LIKE '%package_kind%';
    IF previous_constraint IS NULL THEN
        RAISE EXCEPTION 'operations command/package check is absent';
    END IF;
    EXECUTE format('ALTER TABLE operations DROP CONSTRAINT %I', previous_constraint);

    ALTER TABLE operations
    ADD CONSTRAINT operations_cask_upgrade_policy_check CHECK (
        (command_kind = 'homebrew-upgrade' AND package_kind = 'cask'
            AND cask_upgrade_policy IS NOT NULL
            AND cask_upgrade_policy IN ('skip-self-updating', 'include-self-updating'))
        OR
        (((package_kind = 'formula'
                AND command_kind IN ('homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall'))
            OR (package_kind = 'cask' AND command_kind = 'homebrew-uninstall'))
            AND cask_upgrade_policy IS NULL)
    );
END $$;
