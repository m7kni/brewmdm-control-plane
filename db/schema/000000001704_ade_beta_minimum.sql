-- #4124: an Owner may pair an ADE Mac require choice with an explicit
-- minimum OS version and build. The administrator states the build and the
-- device's seeding service checks it; nothing is derived from the programme.
-- A change or a clear is a replacement choice, so the stored pair is never
-- edited in place. Requiring a programme without a minimum installs nothing.
ALTER TABLE public.mdm_beta_publication_choices
    ADD COLUMN minimum_os_version text,
    ADD COLUMN minimum_build_version text,
    ADD CONSTRAINT mdm_beta_publication_choices_minimum_check CHECK (
        (minimum_os_version IS NULL AND minimum_build_version IS NULL) OR
        (minimum_os_version IS NOT NULL AND minimum_build_version IS NOT NULL
         AND policy_mode = 'require' AND operating_system = 'macOS'
         AND minimum_os_version ~ '^(0|[1-9][0-9]*)([.](0|[1-9][0-9]*))*$'
         AND minimum_build_version ~ '^[0-9]+[A-Z][0-9]+[a-z]?$')
    );
GRANT INSERT (minimum_os_version, minimum_build_version) ON public.mdm_beta_publication_choices TO brewmdm_app;
