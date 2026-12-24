-- brewmdm-migration: 203
-- from-digest: db38fed961f2771dba812c6447dc521f002a2d3f5fb6735bf3f0842142bb70fa
-- to-digest: b0142d559cbfbbe1cd821becd00a219e6e24594b8cb3ca61204b5c8cac9be0d8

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
