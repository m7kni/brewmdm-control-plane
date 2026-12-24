---
kind: explanation
reader: operator
---

# Push certificate custody

Push private keys and issued certificates are encrypted through the instance DEK custody boundary before PostgreSQL receives them. The deployment wrapping key stays outside PostgreSQL and reaches the process through its configured secret reference. Custody coordinates are opaque, immutable references to a database row and version.

The first custody version contains the encrypted private key and its public key. The second version attaches the encrypted issued certificate. Private key and certificate ciphertext use distinct record identities and the dedicated MDM push credential AAD purpose. A database substitution between those fields therefore fails authentication before parsing.

The control plane decrypts the private key to create a CSR, construct the short lived TLS credential used by the push provider, or verify an exact operator-import replay. The Owner HTTP surface returns the public CSR and signed portal artifact only. It never returns a custody coordinate, ciphertext, private key, wrapping key, or customer bearer.

## Backup and recovery contract

A database dump now contains the push private key in encrypted form. Store and transport the dump as secret bearing backup material even though the wrapping key is held separately.

Before any schema operation that drops and recreates the database, preserve and verify a restorable copy of the push custody row and its matching instance envelope. Keep the exact wrapping key version referenced by that envelope available through the configured secret reference. A dump without the wrapping key cannot recover the push identity. A wrapping key without the ciphertext rows cannot recover it either.

The wrapping key reference and its material need independent escrow under the instance operator's backup policy. Never place the material in repository files, command arguments, logs, URLs, evidence, or database columns.

Loss of the custody ciphertext, instance envelope, or wrapping key strands the issued push certificate. Creating a replacement certificate can produce a different immutable topic and orphan every enrolled device. A restore procedure must prove the provider can load the same certificate and topic before a destructive database rebuild proceeds.

Certificate attachment is idempotent for the exact certificate digest. A retry with different certificate bytes is refused. The onboarding repository compares an existing topic before it invokes custody, so a topic changing renewal performs no certificate custody write.

## Runtime composition

When MDM is enabled, the console mounts onboarding at `/settings/mdm-onboarding` and unsigned profile delivery
at `/library/configuration/import`. The optional `BREWMDM_MDM_SIGNING_BEARER_REFERENCE` names a private regular file
containing the genuine customer bearer, without a trailing newline. It is a canonical absolute path,
not the credential itself. If absent, signing remains unavailable; no registry entry is fabricated.
See [Apple push certificate setup](guide/self-hosting/apple.md#apple-push-certificate) to select a
signing endpoint and allow the control plane's outbound address.

## Import an existing hand-issued identity

For an instance whose push certificate was issued before database custody was available, use
`just mdm-import-push /absolute/private-key.pem /absolute/push-certificate.pem 'Apple account hint'`
under the normal instance environment. The installed binary exposes the same `mdm-import-push`
operator command. Arguments are file paths and the renewal account hint, never key material.
The command is silent on success. Keep the original escrow intact.

The private key file must be a regular file owned by the executing user with owner-only permissions,
usually mode 0600. Both paths must be canonical and absolute; symlink leaves and non-regular files
are refused. Each file is limited to 16 KiB. Keys may be one PKCS#8 or PKCS#1 RSA key in PEM or DER,
with a modulus of at least 2048 bits. The public certificate must match that key, be currently valid,
carry TLS client authentication and have the exact configured MDM topic. This checks the issued
identity's properties; it does not independently establish Apple chain trust or APNs acceptance.

Run against an already initialized database using its application role and existing wrapping-key
references. The command never prepares or reapplies the schema and never contacts escrow, Apple,
the signing Worker or an APNs provider. It must not be used to generate a replacement identity.
Ciphertext and the active coordinate, topic, expiry and account hint commit atomically. The normal
instance envelope is prepared through the same wrapping-key configuration as the server.

Import refuses a pending onboarding ceremony, any orphan custody row, or an existing identity that
is not an exact replay. A replay requires one matching custody row, matching certificate and account
hint, and successful decryption of the retained private key and certificate. It performs no new
push-custody sealing. The wizard and import share a transaction advisory lock, acquired before
wizard key generation, so import cannot race a pending or completing ceremony. Standalone custody
writes acquire that lock too. Wizard custody writes share the pending and metadata transaction;
rollback cannot leave a committed key or certificate attachment. Normal same-topic renewal continues
through the wizard.

This is an initial identity import, not a general export/restore tool for a custody-bearing database.
The backup and destructive-schema-reset boundary above still applies. After an authorized import,
prove the same certificate/topic loads and collect actual APNs and device-loop evidence separately.
A successful command exit does not prove that a Mac enrolled or received a wake.

## Forward schema changes

Ordinary schema changes use the embedded chain in `db/migrations`. The whole-schema digest still
identifies the database shape. Startup applies each known forward step under one transaction and
advisory lock, records its content digest in `brewmdm_schema_migrations`, and advances
`brewmdm_schema_state`. An unknown shape or a changed applied step is refused. A fresh database
receives the current schema and the same complete step ledger without replaying historical SQL.

The first step adopts the existing custody-bearing database. Each later schema digest change must
add exactly one matching forward step and the preceding executable schema snapshot. `just gen-check`
checks this contract; the real PostgreSQL fingerprint test compares fresh and migrated structures.
Neither adoption nor a later forward step requires moving the push key, recreating custody, or
re-enrolling devices. Deploy the reviewed new image through your normal deployment process so
its startup path applies the steps. Never apply an adoption step by hand while an older process can
reconnect and enforce its older digest.

Before and after each deploy, record the schema digest, ledger rows, custody id and version, both
channel enrolment ids, and managed endpoint ids. Verify those records by id and run your deployment
checks. Health alone does not prove their preservation. If migration fails, diagnose and fix
forward. A drop is not a migration fallback.

Keep the push identity escrowed in your secret store. That recovery arrangement
and the protected-backup requirements still apply to separately authorized disaster recovery; they
are no longer the procedure for deploying a schema change.
