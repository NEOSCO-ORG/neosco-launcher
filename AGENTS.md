# Working on Neosco Launcher

Read [the handover](docs/HANDOVER.md) and the relevant design document before
changing the implementation. Follow the [roadmap](docs/ROADMAP.md) and add
tests for each delivered behavior. Update the handover when the current state
or a design decision changes.

Keep the repository public-safe. Use generic examples and synthetic fixtures.
Treat environment and application keys as opaque. Preserve the public name,
route and environment variable prefix. Keep deployments, upgrades and rollbacks
under explicit operator control.

The previous implementation lives on the archive branch. Do not import its
source, build products or old implementation instructions into the rebuild.
