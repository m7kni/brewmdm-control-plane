-- brewmdm-migration: 033
-- from-digest: 1e135f489662df3af2a2c0cc9616868107b0392942e57b69ec710635639f800e
-- to-digest: c4b14c561567781a5945c6d535d35016da5ed87c64aed82884c9f3ad71a90a24

-- Document-owned UUIDs recur only within their owning FileVault document.
CREATE TABLE mdm_profile_document_payload_owners (
    payload_uuid uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES mdm_profile_documents(id) ON DELETE RESTRICT,
    UNIQUE (payload_uuid, document_id)
);
INSERT INTO mdm_profile_document_payload_owners(payload_uuid,document_id)
SELECT payload_uuid,document_id FROM mdm_profile_document_payloads;
ALTER TABLE mdm_profile_document_payloads DROP CONSTRAINT mdm_profile_document_payloads_payload_uuid_key;
ALTER TABLE mdm_profile_document_payloads ADD CONSTRAINT mdm_profile_document_payload_owner_fkey
FOREIGN KEY(payload_uuid,document_id) REFERENCES mdm_profile_document_payload_owners(payload_uuid,document_id);
CREATE FUNCTION register_mdm_document_payload_owner() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    INSERT INTO public.mdm_profile_document_payload_owners(payload_uuid,document_id)
    VALUES(NEW.payload_uuid,NEW.document_id) ON CONFLICT(payload_uuid) DO NOTHING;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_document_payload_owner BEFORE INSERT ON mdm_profile_document_payloads
FOR EACH ROW EXECUTE FUNCTION register_mdm_document_payload_owner();
REVOKE ALL ON mdm_profile_document_payload_owners FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_profile_document_payload_owners TO brewmdm_app;

-- Only FileVault exclusion has no source/profile row. Stable bytes may recur
-- in multiple revisions of that same FileVault document, never across owners.
ALTER TABLE mdm_profile_documents ADD CONSTRAINT mdm_profile_documents_id_kind_key UNIQUE(id,editor_kind);
ALTER TABLE mdm_profile_document_revisions ADD COLUMN editor_kind text NOT NULL DEFAULT 'pppc';
-- An absent revision has no profile row from which to read its display name.
ALTER TABLE mdm_profile_document_revisions ADD COLUMN filevault_display_name text;
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_filevault_revision_display_name_check
CHECK (filevault_display_name IS NULL OR (editor_kind='filevault' AND length(filevault_display_name) BETWEEN 1 AND 1024));
UPDATE mdm_profile_document_revisions revision SET editor_kind=document.editor_kind
FROM mdm_profile_documents document WHERE document.id=revision.document_id;
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_profile_document_revision_kind_fkey
FOREIGN KEY(document_id,editor_kind) REFERENCES mdm_profile_documents(id,editor_kind);
ALTER TABLE mdm_profile_document_revisions ALTER COLUMN profile_id DROP NOT NULL;
ALTER TABLE mdm_profile_document_revisions DROP CONSTRAINT mdm_profile_document_revisions_profile_id_key;
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_filevault_document_revision_mode_check
CHECK (editor_kind<>'filevault' OR COALESCE(canonical_payload->>'mode' IN ('enforce','escrow_only','exclude'),false));
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_profile_document_revision_absent_check
CHECK (profile_id IS NOT NULL OR (editor_kind='filevault' AND canonical_payload->>'mode'='exclude'));
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_profile_document_revision_exclude_check
CHECK (editor_kind<>'filevault' OR (canonical_payload->>'mode'='exclude')=(profile_id IS NULL));
CREATE UNIQUE INDEX mdm_pppc_document_revision_profile_key ON mdm_profile_document_revisions(profile_id) WHERE editor_kind='pppc';
CREATE TABLE mdm_profile_document_profile_owners (
    profile_id uuid PRIMARY KEY REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    document_id uuid NOT NULL REFERENCES mdm_profile_documents(id) ON DELETE RESTRICT,
    UNIQUE(profile_id,document_id)
);
INSERT INTO mdm_profile_document_profile_owners(profile_id,document_id)
SELECT profile_id,document_id FROM mdm_profile_document_revisions;
ALTER TABLE mdm_profile_document_revisions ADD CONSTRAINT mdm_profile_document_revision_profile_owner_fkey
FOREIGN KEY(profile_id,document_id) REFERENCES mdm_profile_document_profile_owners(profile_id,document_id);
CREATE FUNCTION register_mdm_document_profile_owner() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
    IF NEW.profile_id IS NOT NULL THEN
        INSERT INTO public.mdm_profile_document_profile_owners(profile_id,document_id)
        VALUES(NEW.profile_id,NEW.document_id) ON CONFLICT(profile_id) DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_document_profile_owner BEFORE INSERT ON mdm_profile_document_revisions
FOR EACH ROW EXECUTE FUNCTION register_mdm_document_profile_owner();
REVOKE ALL ON mdm_profile_document_profile_owners FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_profile_document_profile_owners TO brewmdm_app;
