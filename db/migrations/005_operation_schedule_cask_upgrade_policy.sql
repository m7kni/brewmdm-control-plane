-- brewmdm-migration: 005
-- from-digest: f818c217b8b6a22999b390f644bf93d073aec2d9d74d215bff9e077369b7b8e2
-- to-digest: f3b2461030ff0b950193495629fbd6a66dc054ad2cb8fff9f288cb3de81d0659
ALTER TABLE operation_schedules
    ADD COLUMN cask_upgrade_policy text;

ALTER TABLE operation_schedules
    ADD CONSTRAINT operation_schedules_cask_upgrade_policy_check CHECK (
        (command_kind = 'homebrew-upgrade' AND package_kind = 'cask'
            AND cask_upgrade_policy IS NOT NULL
            AND cask_upgrade_policy IN ('skip-self-updating', 'include-self-updating'))
        OR
        (((package_kind = 'formula'
                AND command_kind IN ('homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall'))
            OR (package_kind = 'cask' AND command_kind = 'homebrew-uninstall'))
            AND cask_upgrade_policy IS NULL)
    );
