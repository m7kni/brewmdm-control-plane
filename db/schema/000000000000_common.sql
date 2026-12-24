CREATE TABLE brewmdm_schema_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE brewmdm_instance_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    public_origin text CHECK (public_origin IS NULL OR public_origin <> ''),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO brewmdm_instance_identity (singleton) VALUES (true);

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO brewmdm_app, brewmdm_delivery;
REVOKE ALL ON brewmdm_schema_state FROM PUBLIC;
REVOKE ALL ON brewmdm_instance_identity FROM PUBLIC;
GRANT SELECT ON brewmdm_schema_state TO brewmdm_app;
GRANT SELECT ON brewmdm_instance_identity TO brewmdm_app;
