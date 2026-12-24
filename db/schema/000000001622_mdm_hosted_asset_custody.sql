-- A version marks a packed, authenticated envelope; the stored triple then covers ciphertext.
ALTER TABLE public.mdm_declaration_assets
    ADD COLUMN content_key_version integer CHECK (content_key_version > 0);

GRANT SELECT (instance_id) ON public.brewmdm_instance_identity TO brewmdm_mdm_assets;
