-- Unnumbered D35 payload. Use identical DDL in the allocated schema fragment
-- and forward transition. No existing row is rewritten or declared verified.
CREATE TABLE public.instance_key_checks (
    domain text NOT NULL CHECK (domain IN ('data-encryption', 'enrollment-lookup', 'mail-quota')),
    key_version integer NOT NULL CHECK (key_version > 0),
    check_value bytea NOT NULL CHECK (octet_length(check_value) = 32),
    PRIMARY KEY (domain, key_version)
);
REVOKE ALL ON public.instance_key_checks FROM PUBLIC;
GRANT SELECT, INSERT ON public.instance_key_checks TO brewmdm_app;
