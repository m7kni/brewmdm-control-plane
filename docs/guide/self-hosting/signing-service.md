---
description: The request and response contract of the push certificate signing service, who may run one, and how to test your own service against it.
kind: reference
reader: integrator
---

# Push certificate signing service

Apple requires a vendor to sign the certificate request that creates your push certificate. BrewMDM sends
the request to a signing service over one HTTPS call. This page is the contract of that call, what Apple
and the agreement ask of whoever runs the service, and the test that checks a service against the contract.
To choose between BrewMDM's service and your own, read [Apple push certificate](apple.md#apple-push-certificate) first.

The source of BrewMDM's signing service is published at
[m7kni/brewmdm-signing-service](https://github.com/m7kni/brewmdm-signing-service) under the
[GNU Affero General Public License version 3](https://github.com/m7kni/brewmdm-signing-service/blob/main/LICENSE),
with a [setup guide](https://github.com/m7kni/brewmdm-signing-service/blob/main/docs/self-hosting.md) for running it
with your own vendor certificate. It holds no certificate, key or deployment configuration of BrewMDM's, and
there is no separate packaged release: run it from the repository, or build your own service to this contract.
If you change that code and run it as a service for others, the licence requires you to offer them your source.
The licence covers the code and grants nothing from Apple.

## What the service does

The control plane generates the push key inside your instance and sends the service only a certificate
signing request (CSR). The service signs the CSR with the vendor signing certificate Apple issued to the
vendor, and returns an upload file for the Apple Push Certificates Portal. The private key of the CSR never
reaches the service. The vendor signing certificate and its key never reach the control plane.

Apple's guide for device management vendors, [Setting up push notifications for your device management
customers][apple-push-setup], describes the signing steps. The service must follow them:

1. Sign the DER-encoded CSR with the private key of the vendor signing certificate, using SHA256 with RSA.
2. Base64-encode the signature, and base64-encode the CSR.
3. Build a property list with the keys `PushCertRequestCSR`, `PushCertSignature` and
   `PushCertCertificateChain`, and base64-encode it.
4. Put the PEM chain in `PushCertCertificateChain`: the vendor signing certificate, Apple's WWDR
   intermediate certificate and Apple's root certificate.

[apple-push-setup]: https://developer.apple.com/documentation/devicemanagement/setting-up-push-notifications-for-your-device-management-customers

## Who may run a signing service

You need a vendor signing certificate from Apple. Apple's page on the
[MDM vendor CSR signing certificate][apple-vendor-cert] says an Account Holder of the Apple Developer
Program or the Apple Developer Enterprise Program who wants one contacts Apple. Apple decides each
request. BrewMDM cannot obtain the certificate for you, shorten the decision or lend you its own.

[apple-vendor-cert]: https://developer.apple.com/help/account/certificates/mdm-vendor-csr-signing-certificate

The Apple Developer Program License Agreement sets the rules for the certificate. This is a summary of the
points that decide how you run the service. The agreement controls if this page and the agreement differ.
The [MDM vendor licence constraints](../../security/mdm-vendor-licence-constraints.md) page records the full set.

- Keep the vendor certificate and its private key inside the service. Do not give it to the control
  plane, a customer or a reseller, and do not place it in a product, image or bundle.
- The agreement allows you to sign CSRs only for customers whose enterprise name and individual contact
  information you have verified. You must give that information to Apple on request. If your service
  signs only for your own organisation, you are the customer. If it signs for anyone else, the duty to
  verify each customer and to keep a record per signing is yours.
- Never generate or handle the customer's push private key. The control plane keeps it.

## The call

The control plane makes this call once for each signing attempt, and again when you recover a pending
request. The endpoint is the **Push certificate signing URL** in **Settings > All settings > Features**, saved by an
Owner after identity confirmation.

### Endpoint

An exact HTTPS URL whose path is `/sign`. It has a host, may have a port, and has no credentials, query or
fragment. The control plane does not follow redirects and gives each call at most 30 seconds. The service
needs a certificate that chains to a root the control plane's host trusts. It must admit the source
address the control plane uses to reach it.

### Request

| Part | Value |
| --- | --- |
| Method | `POST` |
| `Content-Type` | `application/pkcs10` |
| `Authorization` | `Bearer <bearer>` |
| Body | The DER CSR, at most 16384 bytes |

The CSR is a PKCS#10 request for an RSA 2048 key, signed with SHA256.

The bearer has the form `bmv1.<id>.<secret>`. `<id>` is a lower-case UUID. `<secret>` is 32 bytes encoded
as 43 characters of unpadded base64url. The control plane makes no call if the bearer is missing, has
another form or contains a line break. The service decides whether a bearer is authorised, and you choose
how it issues them. Save the bearer in a private file with no trailing newline and point
`BREWMDM_MDM_SIGNING_BEARER_REFERENCE` at it.

### Response

On success the service answers `200` with `Content-Type: text/plain` exactly. A value with parameters, such as
`text/plain; charset=utf-8`, is refused, so check what your web framework adds. The body is at most 65536 bytes
of standard, padded base64 with no line breaks. It decodes to a property list with exactly three keys:

| Key | Value |
| --- | --- |
| `PushCertRequestCSR` | The request body as received, in canonical standard base64 |
| `PushCertSignature` | The signature, in canonical standard base64, not empty |
| `PushCertCertificateChain` | The PEM chain, not empty |

The control plane refuses a response whose CSR differs by one byte from the one it sent, or which has a
missing or additional key.

### Errors

| Status or condition | What the control plane reports |
| --- | --- |
| `401` or `403` | The signing credential was refused |
| `429` or `503` | The service is unavailable. Retry later |
| Connection failure or timeout | The service is unavailable |
| Any other status, a redirect, another content type or a body that fails the checks above | The response is invalid |

The published service answers `400` for a body that is not an acceptable CSR, `401` for a bearer it does not
accept, `404` for another method or content type, `429` at its limit of five signings for one bearer in any
24 hours, and `503` when it cannot sign. Your service chooses its own limit and answers `429` when a caller
reaches it.

The control plane never shows the service's response body. The pending request stays saved after every
failure, and **Recover pending request** sends the same CSR again.

### What is not checked

The control plane does not verify the signature or the chain. Apple's portal does that when you upload the
file, so a wrong signature fails there, not in the console. The conformance test below checks both.

## Test your service

The repository holds a conformance test, `internal/mdm/signingendpoint/conformance_test.go`. It runs the
control plane's own signing client against your endpoint, then checks what the client does not:

- The signature verifies against the first certificate in the chain, using SHA256 with RSA over the CSR.
- Every block of the chain is a PEM certificate.
- A call with no bearer, or with a bearer the service did not issue, answers `401` or `403`.
- A call that carries a valid bearer and a body that is not a CSR does not answer `200`.

The test signs a throwaway CSR, so your service records one signing. Run it from a checkout, with the Go
version named in `go.mod`. Set the endpoint, and the file that holds a valid bearer:

```sh
BREWMDM_SIGNING_CONFORMANCE_ENDPOINT=https://signing.example.net/sign \
BREWMDM_SIGNING_CONFORMANCE_BEARER_FILE=/absolute/path/to/bearer \
  go test ./internal/mdm/signingendpoint -run 'TestSign' -count=1 -v
```

If your service uses a certificate from a private authority, also set
`BREWMDM_SIGNING_CONFORMANCE_CA_FILE` to a PEM file holding that authority's certificate. Without
`BREWMDM_SIGNING_CONFORMANCE_ENDPOINT` the test runs against a built-in reference service, which shows
that the test itself passes against a conforming service.

When the test passes, save the endpoint in **Settings, Features** and start the
[push certificate flow](apple.md#apple-push-certificate).
