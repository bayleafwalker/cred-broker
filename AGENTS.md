# Cred Broker contributor guidance

This repository owns the broker domain model, authorization policy, canonical
repository resolution, provider translation, non-secret receipts, and client
interfaces. Deployment repositories own trust roots, provider identities,
private inventory, and environment rollout state.

- Treat `docs/threat-model.md` as mandatory.
- Caller input never establishes subject, session, or host identity.
- CWD and Git remotes are locators, not authenticators.
- Never expose credential values through logs, exceptions, receipts, argv,
  fixtures, committed configuration, or snapshots.
- Report provider authority gaps and fail closed unless policy accepts them.
- Admin credentials are proxy-only.
- Rotate roots using create-next, validate, promote, retire-old.

Run `uv run --extra test pytest` and `uv build` before handoff.
