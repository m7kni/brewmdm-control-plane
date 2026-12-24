-- brewmdm-migration: 185
-- from-digest: c6025e3243a55bc58a968c06fd7707e40032611791c2c2136410cccd866c68d5
-- to-digest: 012a6726b71c47104326085285f034ee32ff11bb3647cc0fe00c72ee2e9fc378

-- NULL preserves the Boolean-only selector; empty text is configured.
ALTER TABLE public.oidc_emergency_selectors ADD COLUMN claim_value text;
