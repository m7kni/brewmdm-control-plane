---
kind: reference
reader: operator
---

# MDM vendor licence constraints

This page records the product constraints imposed by the Apple Developer
Program License Agreement on an MDM vendor. It is an engineering contract, not
a substitute for the agreement. If this summary and the agreement differ, the
agreement controls.

Source: [Apple Developer Program License Agreement][agreement], English PDF,
Attachment 10, pages 86–87, and the definitions on pages 8–9. The source was read
on 2026-09-03; the PDF metadata records a modification date of 2026-08-18.

## Eligible product and customer

The page 8 definition limits an “MDM Compatible Product” to enterprise server
software whose “primary purpose is enterprise device management” and expressly
excludes products for consumer or personal use unless Apple permits that use in
writing.

Page 9 defines an “MDM Customer” as “a commercial enterprise, such as a
business organization, educational institution, or government agency” and
excludes consumers and personal users unless Apple permits them in writing.

These definitions establish the following product boundary:

- the product carrying MDM remains enterprise device-management software first;
- customer eligibility includes businesses, educational institutions, and
  government agencies;
- consumer and personal use is refused unless written permission from Apple is
  recorded; and
- customer categories not resolved by the definition are not inferred to be
  eligible. They require a recorded eligibility decision before CSR signing.

Attachment 10 section 3.1 also prohibits providing MDM for non-commercial,
personal use and prohibits providing MDM “apart from its use within a
Compatible Product”. BrewMDM therefore does not expose MDM as an unbundled
service or capability.

## Customer verification and CSR signing

Section 4.1 says: “You may sign CSRs only for Your MDM Customers whose
enterprise name and individual contact information You have verified.” It also
requires that information to be provided to Apple on request and requires
cooperation over a customer’s use of MDM or certificate application.

The CSR-signing boundary therefore:

1. requires a verified-customer record before a CSR can be signed;
2. refuses signing when the enterprise name or individual contact information
   is absent, unverified, or ambiguous;
3. records a per-signing audit that can be retrieved if Apple requests the
   verification evidence; and
4. keeps verification authority distinct from possession of a submitted CSR.
   A syntactically valid CSR is not proof that the submitter is eligible.

Automating the ceremony does not relax those checks. Automation may sign only
after the same verified-customer gate has passed.

## Certificate and private-key custody

Section 4.2 prohibits providing, sharing, or transferring the vendor certificate
to any other entity, including customers and resellers. It requires appropriate
security and privacy safeguards and says the certificate may not be included in
the compatible product.

The same section permits a product to help a customer generate keys and send a
CSR, but states: “You may not generate or otherwise access Your MDM Customer's
private key”. Consequently:

- the vendor certificate remains in a sealed signing boundary and is referenced
  by location, never embedded in the control-plane binary, a release bundle, or
  customer configuration;
- customers and resellers never receive the vendor certificate;
- customer private keys are generated and retained in customer custody;
- BrewMDM never accepts, transports, logs, backs up, or otherwise gains access
  to a customer private key; and
- loss or unavailability of either required proof fails closed. It does not
  trigger a locally generated key or another signing path.

Sections 1.1 and 4.1 require the customer to obtain its MDM certificate and
require MDM and its configuration profile to respond to the certificate
assigned to the vendor or customer. Certificate identity is therefore explicit
per customer ceremony; one customer’s certificate or profile is never reused as
another customer’s authority.

## Hosting, support, and responsibility

Section 1.2 requires a secure server to interact with APN or other Apple web
services and forbids excessive use or disruption. A customer-operated server can
satisfy that deployment shape, but self-hosting does not transfer the vendor’s
contractual responsibilities.

Section 4.3 makes the vendor solely responsible for customer support,
documentation, end-user support, and warranties. Self-host installation,
operation, recovery, certificate renewal, and incident documentation are
therefore part of the product obligation rather than optional deployment notes.

Section 5.1 says configuration profiles are sent by the vendor, not Apple, and
makes the vendor solely liable and responsible for their use. Customer terms
and operator documentation must state that responsibility; the UI and audit
records must not imply that Apple initiated or approved a particular profile.

## In-house use, privacy, and revocation

For in-house use, section 2.1 requires employees and authorised developers to be
informed before configuration profiles are installed about the remote access
and management that becomes possible. Section 2.2 prohibits undisclosed
monitoring, phishing, harvesting, and other unauthorised collection. Internal
testing and dogfooding therefore require notice and the same explicit privacy
boundaries as a customer deployment.

Sections 5.2 and 5.3 allow Apple to modify, suspend, or discontinue MDM, modify
or republish the protocol, remove vendor access, and revoke or disable vendor or
customer certificates at its sole discretion. BrewMDM treats certificate or
service revocation as an explicit fail-closed state. Product and recovery docs
must not promise uninterrupted availability or a vendor-controlled restoration
timeline.

[agreement]: https://developer.apple.com/support/downloads/terms/apple-developer-program/Apple-Developer-Program-License-Agreement-English.pdf
