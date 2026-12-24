-- brewmdm-migration: 072
-- from-digest: 2bb3617a2c453f9f8c52b095a27eb17de7513cc5b252296f8f273f6a6aa0f32f
-- to-digest: 5428c050a5561c36905b228efa521149d769fe57d03227d09e6bbd4e2368c246
-- Destructive command custody hardening (BMC-0361). The sealed-body cleanup
-- trigger function from 000000001040 pins its search path and names its table,
-- as the sibling trigger functions in 000000001023 and 000000001039 do. It
-- stays SECURITY INVOKER: the application role already holds DELETE on
-- mdm_sealed_command_bodies, and CREATE OR REPLACE keeps the revoked ACL.
CREATE OR REPLACE FUNCTION public.mdm_sealed_command_bodies_drop_undeliverable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    DELETE FROM public.mdm_sealed_command_bodies WHERE queue_id = NEW.id;
    RETURN NULL;
END
$$;

-- A destructive command's stored payload is secret-free: a Mac Lock PIN lives
-- only in its sealed body and a ClearPasscode UnlockToken only in escrow, each
-- added at delivery. The payload must be an XML plist, so a binary plist cannot
-- hide either key, and must name neither key. Modelled on
-- mdm_commands_filevault_sealed_body_check (000000000916).
ALTER TABLE public.mdm_commands ADD CONSTRAINT mdm_commands_destructive_secret_free_check CHECK (
    request_type NOT IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
    OR (
        substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8')
        AND position(convert_to('<key>PIN</key>', 'UTF8') IN raw_payload) = 0
        AND position(convert_to('<key>UnlockToken</key>', 'UTF8') IN raw_payload) = 0
    )
) NOT VALID;
