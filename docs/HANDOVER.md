# Rebuild handover

## Starting point

The former implementation is preserved on `archive` at `ab87038` with its
21 commits and 165 tracked files. Release tags remain attached to their
original commits. The new `main` starts with independent history. The archive
is historical evidence. Build from the current product decisions.

The repository currently contains planning documents and ignore rules. There
is no engine, UI, build system, CI workflow or new release yet. Pre-existing
ignored build directories may remain in a local checkout. They are outside
the planned source tree.

## Read in order

1. [Architecture](ARCHITECTURE.md) defines runtime boundaries and interfaces.
2. [Deployments](DEPLOYMENTS.md) defines explicit release operations.
3. [Operations](OPERATIONS.md) defines permissions and recovery.
4. [SecOps](SECOPS.md) defines traffic policy and verification.
5. [Roadmap](ROADMAP.md) specifies the first change and milestone gates.

Start with the first milestone's local setup flow. The intended license is
Apache-2.0. Include its text when bootstrapping the implementation. Use
synthetic example data and keep installation identities, infrastructure,
credentials and operational configuration out of this repository.

Keep this page current as code lands. Separate planned work from verified
behavior and identify the platform and integrations actually exercised.
