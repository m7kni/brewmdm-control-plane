-- An outstanding successor still admits only the key the Owner named.
-- The old use records the predecessor device even after recovery closes.
ALTER TABLE public.preauthorized_enrollment_authorizations
    ADD COLUMN repair_of uuid REFERENCES public.preauthorized_enrollment_authorizations (id),
    ADD COLUMN repair_key_fingerprint bytea,
    ADD CONSTRAINT preauthorized_repair_successor CHECK (
        (repair_of IS NULL) = (repair_key_fingerprint IS NULL)
        AND repair_of <> id AND octet_length(repair_key_fingerprint) = 32
    );
CREATE UNIQUE INDEX preauthorized_repair_successor_idx
    ON public.preauthorized_enrollment_authorizations (repair_of) WHERE repair_of IS NOT NULL;
