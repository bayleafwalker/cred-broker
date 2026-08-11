# Provider mapping matrix

## GitHub App

| Internal capability | Installation-token request | Delivery | Authority note |
|---|---|---|---|
| `repo.read` | one repository; Contents read | vend | supports HTTP Git read |
| `repo.write` | one repository; Contents write | vend | supports HTTP Git write; workflows remain excluded |
| `pr.read` | one repository; Pull requests read | vend | metadata is implicitly available |
| `pr.manage` | one repository; Pull requests write; Contents read | vend | branch pushes separately require `repo.write` |
| `pr.merge` | Pull requests write | policy-dependent | merge is higher-risk than generic PR management |
| `release.publish` | Contents write plus endpoint-specific needs | proxy | overlaps ordinary content authority |
| `repo.admin/create/delete` | Administration write | proxy only | raw admin credential is forbidden |

Tokens must specify both `repositories`/`repository_ids` and `permissions`.
Omitting either silently inherits broader installation authority.

## Forgejo 16.0.2

Forgejo v16 Authorized Integrations authenticate API and HTTP Git operations
with a short-lived JWT verified through the broker issuer's OIDC metadata and
JWKS. The integration belongs to a Forgejo user and selects both route scopes
and resources. It therefore removes the standing-token requirement but does
not make Forgejo's permission vocabulary more granular.

Repository permissions remain route-scope based: `write:repository` spans
files, pull requests, and releases. It is broader than `pr.manage` and can
exceed a narrowly interpreted `repo.write`. Use a separate Authorized
Integration per repository/capability profile, with exact claim rules for
`repository`, `capability`, `host_id`, and `sub`. The adapter continues to
return the authority gap, and policy must explicitly accept it for a bounded
development profile or select a structured proxy.

Forgejo v15's specific-repository access-token fallback remains modeled for
rollback/compatibility only. Unknown majors fail closed. Admin operations are
never vended through either adapter.

## Client delivery note

Git's credential-helper query includes protocol, host, and path but not the
intended Git operation. A helper that supports push must request `repo.write`
even when Git is fetching. This is a client-protocol authority gap, not a reason
to widen repository selection. The broker still resolves the path to one
registered repository and records the requested capability.

## Primary provider references

- [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)
- [GitHub installation-token narrowing](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app)
- [Forgejo v16 access-token scopes](https://forgejo.org/docs/v16.0/user/authentication/token-scope/)
- [Forgejo v16 Authorized Integrations](https://forgejo.org/docs/v16.0/user/api/authorized-integrations/)
