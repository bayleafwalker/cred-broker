# Contributing

Changes must preserve the invariants in `docs/threat-model.md` and include a
test that would fail if the relevant authorization or credential boundary
regressed.

```bash
uv sync --extra test
uv run --extra test pytest
uv build
```

Never commit provider credentials, private keys, client certificates, internal
deployment inventories, or real production configuration. Examples must use
reserved domains and synthetic identities.

Provider integrations must translate each internal capability to the narrowest
provider authority available and surface any unavoidable authority gap.
