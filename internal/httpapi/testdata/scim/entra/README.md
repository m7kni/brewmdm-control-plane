# Microsoft Entra ID SCIM 2.0 request fixtures

These are redacted, public-document-derived request shapes for the Microsoft
Entra ID SCIM client, captured on 2026-08-12 from Microsoft Entra
documentation. `use-scim-to-provision-users-and-groups.md` documents PATCH
deactivation; `application-provisioning-config-problem-scim-compatibility.md`
documents PATCH variations including group membership removal; and
`entra-id-scim-api-reference.md` documents discovery and paginated lookups.

They are compatibility fixtures, not captures from an Entra tenant and not
evidence of a live provider integration. The provider password shape is
intentionally ignored: BrewMDM neither needs nor persists a password for its
OIDC-correlated identities.

The stable correlation key exercised by these fixtures is the provider's
immutable `externalId`, configured to equal the existing OIDC subject and
recorded with that OIDC issuer-and-subject pair. This is fixture
compatibility, not proof that a particular Entra tenant has that mapping.
