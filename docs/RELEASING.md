# Package and verify a launcher release

Release publication is an explicit action. A push to main runs checks only.
Prepare the intended version in both desktop version fields and its Cargo
lockfile, and commit reviewed notes at `docs/releases/vX.Y.Z.md` with the
security posture, known limitations, platform signing status, upgrade
procedure and rollback behavior. Tag that exact commit. Start **Package and
publish launcher** on the tag when publication is authorized.

The workflow expects the pinned Base64 Ed25519 public key in the repository
variable `NEOSCO_UPDATE_PUBLIC_KEY`. Keep the matching 64-byte Base64 private
key in the protected releases environment as `NEOSCO_UPDATE_SIGNING_KEY`.
Restrict that environment to reviewed tags. Only the signing step receives
the private key. Keep signing material out of build inputs, arguments and logs.

The workflow runs the normal checks before building. It packages the following
artifacts plus the five raw platform executables, the signed update envelope
and SHA256SUMS.

| Target | Artifacts and ownership |
|---|---|
| Linux x86-64 and arm64 | Portable archive and package-owned DEB and RPM with service management through the CLI |
| macOS | Universal portable archive and a DMG containing the desktop app and its bundled engine |
| Windows x86-64 | Portable ZIP and per-user desktop installer with its own engine |

Use the documented service install and uninstall commands when managing a
system service. Registration is explicit. Stop and unregister the service
before removing its package. Package payloads exclude application data,
configuration and service registrations. The desktop installer never installs
a system service. The macOS build uses ad hoc signing. Apple notarization
and Windows Authenticode require platform signing credentials and separate
verification before claiming publisher trust.

The workflow compares a draft download to the build output. Before
publication it verifies the tag, exact asset inventory, checksums and
hosting digests using the draft release ID. After publication it repeats
these checks against the public download. It
checks the Linux executable identity and mounts the downloaded DMG to check
both architectures and the absence of terminal helpers. If a post-publication
check fails, investigate the published release before announcing it.

Publish the signed `update.json` and raw executables together as GitHub release
assets. The default feed is this repository's `releases/latest/download/update.json`;
the engine permits bounded HTTPS redirects only for repository release URLs to
GitHub release asset hosts, checks the envelope signature, and verifies signed
size and SHA-256 for artifacts. Custom metadata URLs keep same-origin direct
downloads without redirects. Scheduled checks never install. The signed updater
is for portable installations. Upgrade package-owned engines through the package
manager and desktop applications through the desktop installation path.

## Pre-release checks

The Launcher acceptance workflow runs on relevant main pushes and can be
started manually. It uses disposable build identities and never publishes
a release. The Linux check uses two package roots with real dpkg and RPM
databases. It checks package ownership, version, readiness and retained
operator settings. Test public routing and certificate issuance on the
deployment's staging domain separately.

The native service jobs run only on disposable hosted runners. They use
the production update verifier with a temporary key and a local HTTPS
server, prepare the helper plan and run the detached helper against the
registered service. The operator confirmation and request handling are
tested separately by the admin API suite. This drill does not use any
release signing material or publish to a release origin.

The Desktop package acceptance workflow runs on main pushes affecting the
desktop or packaging inputs and can be started manually. On disposable hosted
runners it builds a temporary update identity, verifies the portable archives
and universal binaries, mounts the DMG, installs the Windows per-user package,
launches both desktop applications, confirms the bundled engine starts and is
reused on a second launch, replaces the older test package, then removes the
new package. Both versions must read the same saved port plan. Windows
setup and removal must also refuse a live installation without unregistering
it. Quit the desktop and stop its engine before upgrading or uninstalling. It never uses release signing keys or
publishes an artifact. Platform trust still requires Apple notarization and
Windows Authenticode signing credentials.

To repeat the certificate drill with an existing engine, install the two
[Pebble test tools](https://github.com/letsencrypt/pebble) on PATH and run
`python3 -B packaging/verify_acme.py bin/neosco-launcher`. All listeners
use loopback. The test generates its own authority certificate in a temporary
directory and limits trust in that authority to the test processes.
