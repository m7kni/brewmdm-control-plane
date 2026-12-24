---
kind: reference
reader: operator
---

# Credentials and tokens

Every secret, token and certificate an environment needs, in one place. For each: how a person obtains
it, its format, where the server reads it, and how long it lasts. Exact environment keys and validation
rules are in the [configuration reference](../../operator-guide.md#configuration-reference).

Keep startup secrets in your secret store. Supply them as environment values or private
files as listed below. For keys and tokens sealed by the console, plan to restore both the
database and its wrapping keys. See [upgrade, back up and restore](upgrade-backup-restore.md).

## Generate your own keys

Several values are random keys that you generate once per environment. All of them use the same
format, **canonical base64url**: 32 random bytes, URL-safe alphabet, **no padding**, and the text must
re-encode exactly. A padded value, one in the standard alphabet or one with a trailing newline is a
startup refusal. Check the setting named in `config.key` when present.
Validate the inputs before first start with `brewmdmd recovery-check --config-only` (see [first start](first-start.md)).

```sh
# 32 random bytes as unpadded base64url
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; echo
```

Write each value straight into your secret store. Do not keep it in shell history, a ticket or a file
you leave behind. Generate a different value for every key: several keys are required to differ, and
the server refuses a duplicate.

A value you were handed rather than generated follows the same rule if the server reads it as secret
material. The identity provider's client secret is the main case: the server expects the base64url
encoding of the secret's bytes, not the secret text. See [identity provider](identity-provider.md).

## Keys you generate

None of these has an expiry. They are permanent for the database they protect. Generate once, escrow
before first use, and never regenerate against existing data.

| Credential | Format | Read as | Rotation |
| --- | --- | --- | --- |
| Data-encryption wrapping key and its version | 32 bytes canonical base64url, and a positive integer starting at 1 | `BREWMDM_DEK_WRAPPING_KEY`, `BREWMDM_DEK_WRAPPING_KEY_VERSION` | Supply the old pair as `BREWMDM_DEK_PREVIOUS_*` beside a higher current version until the stored envelope uses the new version. See [rotating the data-encryption wrapping key](../../backup-and-restore.md#rotate-the-data-encryption-wrapping-key). |
| Policy wrapping key | 32 bytes canonical base64url, different from every enrolment key | `BREWMDM_POLICY_WRAPPING_KEY` | None documented. Treat as permanent. |
| SBOM attestation wrapping key, reference and source ID | 32 bytes canonical base64url different from the two above; a reference beginning `brewmdm.sbom-attestation/1/` and at most 255 characters; a lower-case UUID | `BREWMDM_SBOM_ATTESTATION_*` | None documented. Treat as permanent. |
| Mail quota key and version | 32 bytes canonical base64url; positive integer | `BREWMDM_MAIL_QUOTA_KEY`, `BREWMDM_MAIL_QUOTA_KEY_VERSION` | A new key restarts every recipient's quota. |
| Sign-in attempt key and its reference | 32 bytes canonical base64url; a [versioned attempt key reference](identity-provider.md#values-you-give-the-server) | `BREWMDM_OIDC_ATTEMPT_KEY`, `BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE` | Change only through the [binding procedure](../../operator-guide.md#oidc-startup-binding). |
| Pre-authorised enrolment lookup key | One distinct 32-byte canonical base64url key and a positive version number | `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY` and `BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION` | Required to issue and redeem Linux tokens even when the console and agents share one origin. Otherwise optional for installations without pre-authorised enrolment. Keep the [previous key and version](../../operator-guide.md#pre-authorised-enrolment-custody) during rotation. |
| Asset keyring (file) | JSON with a `current` entry and optionally a `previous` one, each holding a positive `version` and a 32 byte canonical base64url `key`; file mode no wider than 0640 | Path `BREWMDM_MDM_ASSET_KEY_REFERENCE`, which must be `/run/brewmdm/mdm-asset-key` | Move `current` to `previous` and add a new `current`. Needed to write credential assets and by the asset sidecar. |
| Database passwords | Any strong value. Use URL-safe characters or percent-encode them in the URL | The `BREWMDM_*DATABASE_URL` values | Change in PostgreSQL and in the store together, then restart. |

The SBOM validator tool paths and the other non-secret settings in the reference are configuration,
not credentials.

## Identity provider values

Obtained from your identity provider. How is on the [identity provider](identity-provider.md) page.

| Credential | Obtained from | Format | Read as | Lifetime and renewal |
| --- | --- | --- | --- | --- |
| Issuer | The provider | Exact HTTPS URL, no user info, query, fragment or explicit `:443` | `BREWMDM_OIDC_ISSUER` | Permanent unless you change provider. A change is a binding change. |
| Client ID | The app registration | Exact string | `BREWMDM_OIDC_CLIENT_ID` | Permanent for the registration. |
| Client secret | The app registration | **Base64url of the secret's bytes, unpadded**, plus a [secret reference and version locator](identity-provider.md#values-you-give-the-server) | `BREWMDM_OIDC_CLIENT_SECRET_MATERIAL`, `..._REFERENCE`, `..._VERSION_LOCATOR` | Set by the provider, often one to two years. Rotate through the binding procedure. |
| Redirect URI | You | Public origin plus `/api/v1/auth/oidc/callback` | `BREWMDM_OIDC_REDIRECT_URI` | Permanent with the origin. |
| First Owner email | You | Bare email address | `BREWMDM_OIDC_FIRST_OWNER_EMAIL` | Remove after first sign-in. |
| Emergency Owner subject, claim and claim value (optional) | The provider | Subject; a dedicated top-level ID token claim name; optionally one exact claim string | `BREWMDM_OIDC_BREAK_GLASS_*` | Permanent until changed through the binding procedure. |

## Apple credentials

Obtained from Apple, or generated with Apple's portals. Steps are on the [Apple setup](apple.md) page.

| Credential | Obtained from | Format | Where the server reads it | Lifetime and renewal |
| --- | --- | --- | --- | --- |
| Device management service token (ADE) | Apple Business or Apple School Manager | Encrypted `.p7m` for the console, decrypted JSON for a host import | **Manage ADE token** or `brewmdmd mdm-import-ade`. Both store the token sealed in the database. | One year. [Renew on the same service](../../runbooks/ade-token-renewal.md). |
| ADE token decryption key | [Create the certificate](apple.md#automated-device-enrolment-the-service-and-its-token) in the console or supply your own public certificate to Apple | RSA private key | Console setup seals it in the database. For a host import you hold the key outside BrewMDM. | Keep the matching key for future token downloads or replace the public certificate on the same service. |
| Apple Business API key | Apple Business, Settings, API | A JSON file `<version>.json` with `version`, `clientId`, `keyId`, `privateKeyPem`, `expiresAt`; the key is EC P-256 | File in the directory named by `BREWMDM_APPLE_BUSINESS_CUSTODY_DIR`; the service ID and version are chosen in Settings | The key does not expire at Apple. `expiresAt` is your own deadline. Alarms at 60, 30, 14 and 7 days. |
| Push certificate and private key | The console generates the key and a signed request; you submit it at the Apple Push Certificates Portal | Sealed in the database; never shown | Console flow, Settings, Setup | One year. Renew with the same Apple account in the portal, and upload in the console. |
| Signing service customer bearer | The operator of the vendor signing service | Opaque token in a private file, no trailing newline | Path `BREWMDM_MDM_SIGNING_BEARER_REFERENCE` | Set by the issuer of the bearer. |
| SCEP issuing CA (file) | `brewmdmd mdm-bootstrap`, or `brewmdmd mdm-issuing-install` under [your own certificate authority](../../mdm-scep-bootstrap.md#use-your-own-certificate-authority) | Private JSON file `runtime.json` holding the issuing key, the public root and any intermediate certificates | Path `BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE` and version `BREWMDM_MDM_SCEP_CA_SECRET_VERSION` | Issuing CA three years from `mdm-bootstrap`, or as your certificate authority sets. See [renewal calendar](renewal-calendar.md). |
| SCEP offline root | `brewmdmd mdm-bootstrap` | RSA 4096 key and certificate, PEM | Never on the server | Ten years. Escrow offline. Not created when your own certificate authority signs the issuing CA. |
| External enrolment CA connection (optional) | Your own CA: its SCEP URL, static challenge and certificate chain. See [external enrolment CA](external-enrolment-ca.md) | URL, text and PEM certificates, entered in the console | URL and challenge sealed in the database and never shown again | Until you change the challenge at the CA or the chain expires. Every enrolment profile carries the challenge, so allow requests from the control plane host only. |
| Apps and Books content token (optional) | Apple Business, Apps and Books | Token string, entered in the console | Sealed in the database | Alarmed. Replace as Apple requires. |

## Certificates and trust

| Credential | Obtained from | Format | Where it is read | Lifetime and renewal |
| --- | --- | --- | --- | --- |
| Server certificate for each public, device and asset hostname | A public certificate authority, for example through ACME | PEM chain and key | By your TLS edge, not by BrewMDM | Per your authority. The server watches the chains it sees and raises 60, 30, 14 and 7 day alarms. |
| Asset terminator's client trust bundle | The public SCEP chain: the root, the issuing certificate and any intermediates between them. With an [external enrolment CA](external-enrolment-ca.md), its chain as well | PEM certificates | By your asset TLS terminator | Changes when the issuing CA or the external chain is replaced. Trust both chains while identities from the earlier one are in use. |
| PostgreSQL server CA | Your database operator | PEM certificate, read-only file | Referenced by the `sslrootcert` parameter of each database URL | Per your database certificates. |

## Optional integrations

Outbound email, Slack and webhook destinations, the package bucket and the advisory providers are configured in the console
under Settings, and their credentials are write-only once saved. OTLP telemetry is configured through
the standard `OTEL_EXPORTER_OTLP_*` variables; any authentication header is a secret and belongs in
your store. See the [configuration reference](../../operator-guide.md#configuration-reference).
