-- brewmdm-migration: 211
-- from-digest: 616fd3f141bd0ef2154334afe455f863e2fc81d5d532e75a9a02b9cf5b83326c
-- to-digest: 7b1dec60c4fa469dd432dba3a24975171cf935b639ef041d66a1fbc3cc0db0d9
-- brewmdm-migration: seal-mdm-hosted-assets-v1
-- The runner must seal credential rows in this transaction before recording this step.
ALTER TABLE public.mdm_declaration_assets
    ADD COLUMN content_key_version integer CHECK (content_key_version > 0);

GRANT SELECT (instance_id) ON public.brewmdm_instance_identity TO brewmdm_mdm_assets;
