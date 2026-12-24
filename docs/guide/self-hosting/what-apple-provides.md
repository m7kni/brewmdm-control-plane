---
description: What you can run alone when you self-host BrewMDM, what Apple issues to you, and what needs Apple's MDM vendor certificate and how BrewMDM provides it.
kind: explanation
reader: operator
---

# What you run and what Apple provides

You can run the whole control plane yourself. One part needs Apple-issued vendor material that you cannot create: the signature on the push certificate request. This page sorts every piece into what you run alone, what Apple issues to you, and what needs the vendor certificate.

## What you run alone

You need no Apple-issued vendor material for these.

| Piece | Notes |
| --- | --- |
| Control plane, console and PostgreSQL | One process and your own database. See [requirements](requirements.md). |
| Sign-in | Your own OpenID Connect provider. See [identity provider](identity-provider.md). |
| Homebrew management | Works without any Apple MDM input. A server started without those inputs still serves the console and Homebrew management. See [Apple setup](apple.md). |
| SCEP issuer | You create the hierarchy and hold the keys. Each device receives its signing identity from it, or from [a CA you already run](external-enrolment-ca.md). See [SCEP issuer](apple.md#scep-issuer). |
| Wrapping keys and secrets | You generate and escrow them. See [credentials and tokens](credentials-and-tokens.md). |
| TLS certificates | Publicly trusted certificates for the origins devices use. See [network and TLS](network-and-tls.md). |
| The Linux agent package | [Enrol a Linux machine](../getting-started/index.md#enrol-a-linux-machine) with a single-use token. You need no Apple account. |
| The macOS agent package | BrewMDM signs and notarises it. You do not need an Apple Developer account to deploy it. See [the overview](index.md#macos-agent-publishing-and-self-hosting). |

## What Apple issues to you

Apple issues each of these to your organisation, and you hand it to your own server. BrewMDM holds none of them.

| Piece | What it does | Where you get it |
| --- | --- | --- |
| Automated enrolment server token | Lets BrewMDM read and sync the devices Apple assigns to your device management service | Apple Business Manager or Apple School Manager |
| Apple Business API account and key | Reads your organisation's devices and, on request, assigns them to your service. Optional | Apple Business, under API |
| Apps and Books content token | Lets BrewMDM manage app licences for one location | Apple Business, for the location |
| Managed Apple Account or Apple Account | Signs in to the Apple Push Certificates Portal and owns each yearly renewal | Apple |

Each has its own expiry. See the [renewal calendar](renewal-calendar.md).

## What needs Apple's MDM vendor certificate

Apple's push service wakes enrolled devices. Without a push certificate, BrewMDM cannot wake them. Apple's portal issues a push certificate only for a certificate request that a vendor has signed with an MDM vendor CSR signing certificate.

Apple issues that certificate to an Account Holder of the Apple Developer Program or the Apple Developer Enterprise Program who asks for it, and Apple decides each request. It is not shared with customers or resellers, and it may not be placed in a product. This is why you cannot create it yourself and why BrewMDM cannot hand you its own.

You have two routes, set out in [Apple push certificate](apple.md#apple-push-certificate):

| | Route one: the BrewMDM signing service | Route two: your own signing service |
| --- | --- | --- |
| Who holds the vendor certificate | BrewMDM's operator, in a sealed signing service | You |
| What you hold | A customer credential for that service | The vendor certificate, issued by Apple on your request, and a service that uses it |
| What BrewMDM provides | The signature on your request. Your push private key stays in your instance and never reaches the service | Nothing for signing |
| Who may use it | Verified customers, because Apple's agreement allows signing only for customers whose enterprise name and individual contact have been verified | Whoever holds the certificate, under the same agreement |

Apple's agreement describes a customer as a commercial enterprise, such as a business, an educational institution or a government agency, and refuses consumer and personal use unless Apple permits it in writing. The [MDM vendor licence constraints](../../security/mdm-vendor-licence-constraints.md) record the points that bind a vendor. The agreement controls where it differs from this page.

Neither route lets BrewMDM see your push private key, and neither lets you see BrewMDM's vendor certificate. Apple can revoke or disable a vendor or customer certificate at its discretion. BrewMDM treats that as a failed state and promises no timescale for restoring it.

## Compare with other products

To hold another product against this page, ask which of these pieces it asks you to obtain, which it holds for you and whether you can leave. The [capability comparison](../capabilities/index.md) sets out the rest by capability.
