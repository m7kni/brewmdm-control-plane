ALTER TABLE operations
    ADD COLUMN cask_upgrade_policy text;

ALTER TABLE operations
    DROP CONSTRAINT operations_check2;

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
