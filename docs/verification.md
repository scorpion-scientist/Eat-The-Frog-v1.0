# v1 implementation verification · 2026-12-02

The following checks were run in the development Linux workspace. These results
cover the implementation, not Android/Windows hardware certification.

| Check | Observed result |
| --- | --- |
| SQLite API/auth integration | 15 passed; 2 PostgreSQL-only tests skipped |
| PostgreSQL 17 API/auth integration | 17 passed, including simultaneous starts and pairing redemption |
| Alembic initial migration and schema comparison | Passed; no pending schema operations |
| Go policy/resolver tests with race detector | Passed |
| Windows amd64 cross-build | Passed; output verified as a Windows PE executable |
| Android debug build (SDK 35, JDK 17) | `assembleDebug` passed |
| Android JVM unit tests | 7 passed: 4 policy-clock tests and 3 DNS-packet tests |
| Android APK signature/package | v2 signature verified; `com.eatthefrog.focus.debug`, min SDK 28, target 35 |
| Local and production Compose configuration | Both validated |
| API Docker build | Passed |
| Non-root, read-only API container | Migrations, live health and authenticated pairing passed with writable temporary DB |
| Windows developer ZIP | Archive integrity check passed; includes agent, installer, uninstaller and docs |

The Cloud Docker build used the environment's existing proxy CA as a temporary
BuildKit secret for dependency downloads. No CA or credential was added to source
or an image layer. A restrictive-checkout file-permission issue found during
the live container check was fixed with an explicitly owned source COPY.

GitHub Actions now defines backend/PostgreSQL, Linux/Windows Go and Android
artifact jobs. A successful local run does not imply that a remote CI run has
already completed; inspect the repository's Actions tab for its current result.

Development artifacts are generated under the ignored `artifacts/` directory:

- `eat-the-frog-android-v0.1.0-debug.apk`
- `eat-the-frog-windows-v0.1.0-unsigned.zip`
- `SHA256SUMS`

No physical Android device, Android emulator UI or Windows installation was
available for behavioral acceptance in this workspace. Browser/OS encrypted DNS,
native permission changes, TCP resolver retries, actual Windows interface edits,
watchdog crash/reboot restoration, sleep/wake, and network transitions still
require the checklist in [acceptance.md](acceptance.md). Real OIDC provider
configuration and signed distribution remain operator/release setup steps.
