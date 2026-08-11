# Security invariants

The implementation is governed by these invariants from the 2026-08-11
credential-broker handoff:

- **INV-001:** devbox compromise cannot directly retrieve forge-admin root.
- **INV-002:** repository A write authority cannot be used against repository B
  unless B is independently authorized.
- **INV-003:** caller-controlled environment variables cannot increase authority.
- **INV-004:** admin credential material is never returned by the normal API.
- **INV-005:** every credential issue or proxied privileged action has a
  non-secret receipt.
- **INV-006:** every policy decision names its policy revision.
- **INV-007:** decommission/revoke prevents issuance before cleanup.
- **INV-008:** authority broader than requested policy is detectable.
- **INV-009:** root rotation overlaps old and next roots until validation.
- **INV-010:** break-glass use is independently visible and auditable.

Phase 1 directly enforces INV-002 through INV-008. INV-001 is preserved by
having no root-secret interface. INV-009 and INV-010 remain required gates for
provider-key lifecycle and production operations.

## Trusted boundary

`AuthenticatedContext` is transport-owned state. Callers submit a
`CapabilityRequest`, which deliberately has no subject, session, hostname, or
provider-permission fields. Production HTTP handlers must construct the former
only after authentication and pass both objects separately to the broker.

Repository paths are resolved with `realpath`, mapped to a registered local
root, and checked against the root's actual Git remote. A symlink or remote edit
can therefore cause drift denial, never a different repository grant.
