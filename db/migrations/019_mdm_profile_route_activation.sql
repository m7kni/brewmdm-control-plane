-- brewmdm-migration: 019
-- from-digest: e9f8fafd85caf17c7364973a4b05eb91d56f1c68cd08a85013a193b3e7c42a7e
-- to-digest: badf7dfcbd1e89101d895109ce04d88cefe0135bf83fed7d9da0d267e5b5b0f2
-- Extend route ownership to the predicate-free simple activation paired with
-- each legacy profile configuration.
ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_legacy_origin_check;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_legacy_origin_check CHECK (
    (declaration_type <> 'com.apple.configuration.legacy' OR origin = 'profile_route')
    AND (origin <> 'profile_route' OR
        (declaration_class = 'configuration' AND declaration_type = 'com.apple.configuration.legacy') OR
        (declaration_class = 'activation' AND declaration_type = 'com.apple.activation.simple'))
) NOT VALID;
