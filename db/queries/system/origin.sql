-- name: ReadPublicOrigin :one
SELECT public_origin
FROM brewmdm_instance_identity
WHERE singleton AND public_origin IS NOT NULL;
