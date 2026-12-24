---
kind: guide
reader: operator
---

# Instance SCEP bootstrap

Run `just mdm-bootstrap /absolute/new/private-directory` on a fresh self-hosted instance. The directory must not exist. The command generates a ten-year RSA 4096 root with path length one and a three-year RSA 2048 issuing CA with path length zero. Device identities last one year, capped thirty days before the issuing CA expires. Existing material is never replaced.

`reference.env` names `runtime.json` and version 1. Configure those two SCEP reference settings together with MDM enablement and the existing push settings. The reference resolves to a private regular JSON file at startup. A deployment secret resolver may materialize this versioned file from its own instance secret store. The file must be readable only by the runtime owner. The process reads the issuing key and public root certificate only. It never contacts the offline root store.

Escrow `offline-root.pem` separately from runtime deployment. It is needed to issue the next intermediate. Keep a recovery copy of the issuing material too. Losing the issuing key prevents further issuance; losing the offline root prevents a trusted successor. Never put the offline root file into a runtime mount. The public `root.pem` may be distributed freely.

The process rejects mismatched keys, version drift, unknown fields, an issuing certificate used as its own root, invalid chains, a chain deeper than a path length above it allows and an issuing CA inside its renewal guard. GetCACert returns the issuing certificate, then any intermediate certificates, then the public root. Renewals validate to the root and require a current recorded device identity associated with an enabled enrolment. They preserve ExtKeyUsageAny because the identities sign CMS messages rather than authenticate a TLS client.

The online issuing certificate must permit certificate signing, digital signatures and key encipherment. It signs SCEP replies and decrypts request envelopes, so a CA that only permits certificate signing cannot serve this transport. These usages are required by [RFC 8894 section 2.1.2](https://www.rfc-editor.org/rfc/rfc8894.html#section-2.1.2); Apple rejects GetCACert with error -67731 when the response has no encryption-capable certificate. Startup rejects such runtime material with a key-usage error.

Certificates created before this check may lack key encipherment even though chain verification succeeds. Correct the issuing certificate with its existing root signer before deploying this validation, retaining the issuing public key, subject, validity and path-length constraint. Bootstrap is for new instances and must not be used to replace an existing hierarchy. Keep the offline root outside runtime deployment and retain all existing encrypted custody and device records during this correction.

Initial challenges are random, hashed in PostgreSQL, expire after fifteen minutes and are consumed atomically once in the same transaction that records the issued certificate. Invalid challenges are refused before signing, and no SCEP success returns before the transaction commits. Initial Authenticate binds it to one device channel. Arbitrary signed certificates cannot establish an enrolment. Device check-in and connect use detached Mdm-Signature authentication; the server does not mount `/MDMServiceConfig`. [Account-driven discovery](guide/apple-mdm-onboarding/index.md#account-driven-enrolment) is a separate route.

The local composition test uses generated keys, real PostgreSQL, the instance encryption manager and real HTTP requests. It is server evidence. Actual macOS enrolment, APNs wake-up and identity replacement still need checking on real devices.

The SCEP endpoint answers `GetCACaps` with `POSTPKIOperation`, so clients submit their certificate requests through the supported POST transport. Rejecting discovery makes macOS fall back to GET and receive HTTP 405 before issuance. This advertises the implemented transport only; it does not claim `SCEPStandard` compliance or unverified algorithm capabilities.

## Use your own certificate authority

The issuing CA can sit under a certificate authority you already run, in place of the root that
`mdm-bootstrap` creates. Device identities and signed enrolment profiles then chain to your root.
BrewMDM still issues every device identity itself: your certificate authority signs one subordinate
CA certificate and sees no device certificate.

1. Run `just mdm-issuing-request /absolute/new/private-directory`. The directory must not exist. The
   command writes `issuing-key.pem`, a new RSA 2048 private key, and `issuing-request.pem`, a
   certificate request. The request asks for a certificate authority with path length zero that
   permits certificate signing, digital signatures and key encipherment.
2. Have your certificate authority sign `issuing-request.pem` as a subordinate CA. Keep all three
   usages, or startup rejects the material with a key-usage error. Path length zero is recommended,
   because the issuing key is online. BrewMDM does not require it.
3. Save the signed issuing certificate as one PEM file. Save your self-signed root and every
   intermediate certificate between it and the issuing certificate as a second PEM file, in any order.
4. Run `just mdm-issuing-install /absolute/new/private-directory /absolute/issuing-certificate.pem /absolute/chain.pem`.
   The command applies the startup checks, then writes `runtime.json`, the public `root.pem` and
   `reference.env` into the directory. It never replaces installed material.
5. Deliver `runtime.json` and configure the two SCEP reference settings as for a bootstrapped
   hierarchy. `runtime.json` holds the issuing key, so keep `issuing-key.pem` only as your recovery
   copy and never in a runtime mount.

No offline root file is written: your certificate authority is the trust anchor, and it issues the
next issuing certificate when this one nears expiry. Repeat the steps in a new directory to replace it.

Limits:

- The chain file must hold exactly one self-signed root and only certificates on the path to it. In
  `runtime.json` the intermediates are in `chain_certificates_pem`. An intermediate that is missing,
  expired or not on the path is refused.
- A certificate above the issuing CA that states a path length must allow for the issuing CA and
  every intermediate below it. A certificate that states none allows any depth.
- The issuing key is an RSA 2048 key in a file on the server. Your certificate authority cannot hold
  it, and anyone who reads the file can sign certificates that chain to your root.
- Your certificate authority sets the issuing certificate's lifetime. The thirty-day renewal guard and
  the cap on device identity lifetime apply to it unchanged.
- BrewMDM does not check whether your certificate authority has revoked the issuing certificate or an
  intermediate.

### Move an instance to another hierarchy

Install the new material in a new directory, point the two SCEP reference settings at it and restart
the server. Enrolled devices keep working: a device is admitted by its recorded identity, not by the
chain above it. New identities come from the new issuing CA. A SCEP `RenewalReq` signed with an
identity from the earlier hierarchy is refused, because that request is verified to the current root.
Anything that verifies device certificates by chain, such as the
[asset terminator](guide/self-hosting/network-and-tls.md), must trust both chains while identities
from the earlier hierarchy are in use.

## Have an external certificate authority sign identities

By default the built-in CA signs every enrolment identity. Your own SCEP CA can sign them instead, with
BrewMDM passing each request on. The hierarchy on this page is still required: it signs profiles and SCEP
replies, and issues hardware-attested identities. [External enrolment CA](guide/self-hosting/external-enrolment-ca.md)
covers set-up, renewal, revocation and limits.

## Generate an enrollment profile

With the configured instance database and online SCEP runtime available, run
`just mdm-enrollment-profile /absolute/push-certificate.pem /absolute/enrollment.mobileconfig`.
The public push certificate must match the configured topic and be valid now. The output path must
not exist. The command writes a mode 0600 CMS profile containing a single-use 15-minute challenge.
It signs with the instance online issuer and includes the public chain up to its root. It never uses
the vendor certificate. The profile identifiers remain stable for the instance origin. Transfer only the profile
to the intended test Mac and install it through System Settings; generating a file is not enrollment.

Keep the output private, even after its challenge expires. The database commits the challenge and
renewal template together before the file is published. Use a destination filesystem that supports
hard links: the command publishes the complete private file without replacing an existing path.
If publication fails after commit, let the reservation expire and run the command again. A retry
issues a fresh challenge rather than resuming an unpublished reservation.
