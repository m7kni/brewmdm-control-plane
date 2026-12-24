-- NULL preserves the Boolean-only selector; empty text is configured.
ALTER TABLE public.oidc_emergency_selectors ADD COLUMN claim_value text;
