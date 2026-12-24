-- brewmdm-migration: 066
-- from-digest: 49adaf0ab512d17c85fd962644b77be0eacbd7ac22def16615983a20cbaa3666
-- to-digest: f76b56dc272320a8c257324cb8eb0bdcacf6cc3c78e9ed7d1928be8ef4daf4f9
-- A renewal of the instance ADE token keeps mdm_enrolments.ade. Every import
-- mints a new credential version, so fragment 1034's comparison of the bridge
-- provenance version with the new row cleared the bit on every renewal.
--
-- The organisation is AccountDetail org_id (Apple: "The customer ID"). The
-- account_hint is admin_id, the person who generated the token, so a renewal
-- downloaded by another admin of the same organisation changes it; it plays
-- no part here. org_id is optional on the wire and NULL on rows written before
-- this step, and a NULL never matches, so such a row is treated as another
-- organisation.
ALTER TABLE mdm_instance_credentials ADD COLUMN org_id text;
ALTER TABLE mdm_instance_credentials ADD CONSTRAINT mdm_instance_credentials_org_id_check
    CHECK (org_id IS NULL OR (credential_kind = 'ade-token' AND octet_length(org_id) BETWEEN 1 AND 255));
-- Both token writers upsert the row, and ON CONFLICT DO UPDATE needs UPDATE on
-- every column it sets. The credential trigger below fires on any change of
-- org_id, so a raw update of it alone clears rather than staging a renewal.
GRANT UPDATE (org_id) ON mdm_instance_credentials TO brewmdm_app;

-- A renewal is an update of the ade-token row that keeps its secret reference,
-- server_uuid and a non-NULL org_id. It clears only active bridges whose
-- provenance names another server or reference than the row now holds. Any
-- other update (server, organisation or reference changed, or org_id NULL on
-- either side), a change of kind and a removal clear every active bridge. The
-- function stays a definer with no application grant and only ever clears.
CREATE OR REPLACE FUNCTION clear_mdm_ade_eligibility_on_credential_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP<>'DELETE' AND NEW.credential_kind='ade-token'
    AND OLD.secret_reference=NEW.secret_reference AND OLD.server_uuid=NEW.server_uuid AND OLD.org_id=NEW.org_id THEN
  UPDATE public.mdm_enrolments enrolment SET ade=false
  FROM public.mdm_ade_enrolment_bridges bridge
  JOIN public.mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
  WHERE bridge.state='active' AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade
    AND (origin.server_id, origin.credential_reference)
        IS DISTINCT FROM (NEW.server_uuid COLLATE "C", NEW.secret_reference);
 ELSE
  UPDATE public.mdm_enrolments enrolment SET ade=false
  FROM public.mdm_ade_enrolment_bridges bridge
  WHERE bridge.state='active' AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade;
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_credential_change() FROM PUBLIC;
DROP TRIGGER mdm_ade_eligibility_credential_change ON mdm_instance_credentials;
CREATE TRIGGER mdm_ade_eligibility_credential_change AFTER UPDATE ON mdm_instance_credentials
FOR EACH ROW WHEN (OLD.credential_kind='ade-token' AND (NEW.credential_kind, NEW.secret_reference, NEW.secret_version_locator, NEW.server_uuid, NEW.org_id)
    IS DISTINCT FROM (OLD.credential_kind, OLD.secret_reference, OLD.secret_version_locator, OLD.server_uuid, OLD.org_id))
EXECUTE FUNCTION clear_mdm_ade_eligibility_on_credential_change();

-- The renewal branch keeps a bridge admitted under an earlier version. That
-- relies on every bit-carrying active bridge having been admitted under the
-- current server and organisation. Activation sets the bit only when the
-- provenance matches the token row it locks, and every other row change takes
-- the clear-all branch above. A token write made before fragment 1034 applied
-- cleared nothing, so clear once, here, every active bridge whose provenance
-- does not match the current ade-token row.
UPDATE mdm_enrolments enrolment SET ade=false
FROM mdm_ade_enrolment_bridges bridge
JOIN mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
WHERE bridge.state='active' AND enrolment.id=bridge.actual_enrolment_id AND enrolment.ade
  AND NOT EXISTS(SELECT 1 FROM mdm_instance_credentials token
    WHERE token.credential_kind='ade-token'
      AND (origin.server_id, origin.credential_reference, origin.credential_version::text)
          = (token.server_uuid COLLATE "C", token.secret_reference, token.secret_version_locator));
