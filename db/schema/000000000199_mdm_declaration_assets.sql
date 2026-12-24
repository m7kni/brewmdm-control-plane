CREATE TABLE mdm_declaration_assets (
    declaration_id uuid PRIMARY KEY REFERENCES mdm_declarations(id) ON DELETE CASCADE,
    content_type varchar(255) NOT NULL,
    content bytea NOT NULL CHECK (octet_length(content) > 0),
    content_length bigint NOT NULL CHECK (content_length = octet_length(content)),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32 AND content_sha256 = sha256(content)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_declaration_assets FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_declaration_assets TO brewmdm_app;
