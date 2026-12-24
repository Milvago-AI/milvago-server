# Running Milvago Community locally

## Install Milvago Community

On a Linux server with Bash, `curl`, Internet access and `root` or `sudo` privileges, run:

```bash
curl -fsSL https://get.milvago.ai | bash
```

For shared access, enter your full public URL at the `Milvago public URL [http://localhost:4020]:` prompt, for example `https://milvago.example.com`.
The `http://` or `https://` prefix is required; no path, query string or fragment is allowed.
An invalid URL stops the installer. Public mode binds the gateway to the host network on port `4020`; prepare DNS and an HTTPS reverse proxy to the server private IP before sharing the console.

Press Enter for local access. It uses `http://localhost:4020` and binds port `4020` only to `127.0.0.1`. An explicit `http://localhost:4020` or `http://127.0.0.1:4020` selects the same local mode. Local mode opens no additional host ports; the application and identity service remain internal. Open it in a browser on the server, or from another computer create an SSH tunnel first:

```bash
ssh -L 4020:127.0.0.1:4020 user@server
```

Then open `http://localhost:4020` on that computer. The prompt reads from the terminal even when piped into Bash. Without a controlling terminal and no supplied URL, the installer selects local mode.

To provide the URL directly and skip that question:

```bash
curl -fsSL https://get.milvago.ai | MILVAGO_PUBLIC_URL=https://milvago.example.com bash
```

Replace the example address with your own. This does not suppress any required `sudo` password prompt.
For a non-interactive local installation, set an empty value instead:

```bash
curl -fsSL https://get.milvago.ai | MILVAGO_PUBLIC_URL='' bash
```

No GitHub account or token is needed.
The short URL serves the latest published installer, which pins an exact image version and digest.

For public access, the installer does not create DNS records or issue your HTTPS certificate. Keep the server clock synchronized.
At completion, open the displayed URL, retrieve `MILVAGO_SETUP_TOKEN` from the `.env` path printed by the
installer, and complete the browser wizard to create the administrator. Keep this file private.

With installer 1.0.3 and later, an existing Docker command is checked before installing prerequisites or Docker packages. Under WSL, a Docker command found under `/mnt/` is rejected with instructions to enable **Docker Desktop > Settings > Resources > WSL integration** for that distribution. If `docker --version` fails, repair or remove the existing command before retrying. A working Linux Docker command is preserved; missing Docker or Compose can still be installed on supported distributions.

## Install a specific version

The repository copy of `install-private.sh` is a non-executable template. Download the installer,
its checksum file, and its immutable release description anonymously from the public `v1.1.0`
release:

```bash
mkdir milvago-install && cd milvago-install
release_url=https://github.com/Milvago-AI/milvago-server/releases/download/v1.1.0
curl -fLO "$release_url/install-private.sh"
curl -fLO "$release_url/SHA256SUMS"
curl -fLO "$release_url/release.json"
sha256sum --check SHA256SUMS
bash install-private.sh
```

`wget` can replace each `curl -fLO` command. No GitHub CLI login, GitHub token, or registry
credential is required. The server image is pulled anonymously from
`ghcr.io/milvago-ai/milvago-server:1.1.0` using the exact digest recorded in `release.json`.

The release pipeline generates `install-private.sh`, `SHA256SUMS`, and `release.json` together.
They bind the server version, full commit, image digest, and cosign signature verification to
that release. `MILVAGO_VERSION`, when set, must equal `1.1.0`; the installer rejects a different
or floating value. It never uses `latest`.

On a first standalone installation, the installer obtains the public server source pinned to
the release commit and places it in `$HOME/milvago-community`. Set `MILVAGO_DIR` to another absolute
path if needed. A downloaded installer also refreshes its initialization helpers and projection
role SQL from that exact release. It preserves the existing base Compose file, bootstrap script,
realm, secrets and database volumes. A complete source checkout uses its local helpers.

Before detecting a host address or beginning installation, the script checks the core utilities,
`tar`, `gzip`, a CA certificate bundle, and either `curl` or `wget`; it keeps an existing `wget`.
When neither `ip` nor `hostname` is available and `MILVAGO_HOST_IP` is unset, it also needs the IP
utility. On Debian and Ubuntu, missing prerequisites are installed with `apt-get`; on RPM-family
systems, the script uses `dnf` or `yum`. It resolves an exact candidate version for every missing
package before the transaction, installs only those packages without a system-wide upgrade, and
verifies the tools after installation. Root or `sudo` is required only when packages are missing.

The script installs missing Docker Engine and incompatible or missing Compose packages through
Docker's official package repositories only on supported Ubuntu, Debian, Fedora, RHEL 8–10, and
their supported derivatives. Existing working Docker installations are left in place. Other Linux
distributions can run the installer when Docker, Compose, and the prerequisites already exist. If
missing prerequisites require an unsupported package manager, the installer stops with a clear
error; it does not claim support for every distribution or version.

The base image contains the server and console only. The installer also downloads the pinned
Community `0.7.44` Windows and Linux agent bundle anonymously from its public release, verifies its
SHA-256, Ed25519 signatures, and manifest expiration, then mounts the verified files read-only so the console can provide
agent downloads. Version `0.7.44` is shared by the Community agent and browser extension.
The console delivers one Windows ZIP containing the immutable MSI, its matching script, an
organization provisioning JSON and an installation `README.md`. The Windows MSI has no
Authenticode publisher signature yet. The base image does not host a browser extension. Before a
first installation, the script asks for the public HTTP or HTTPS origin where users will open
Milvago, for example `https://console.example.test`. It never guesses a LAN address. The value must
be an origin only: no path, query, or fragment. For unattended public installation, set
`MILVAGO_PUBLIC_URL=https://console.example.test`; this skips the prompt. Leaving the prompt blank,
setting `MILVAGO_PUBLIC_URL=''`, or explicitly choosing `http://localhost:4020` or
`http://127.0.0.1:4020` uses local mode: Caddy binds only `127.0.0.1:4020` and the application URL
is `http://localhost:4020`. With no controlling terminal and no URL, local mode is selected. Public
mode binds Caddy to the host network on port 4020. The script prints the selected URL and the path to
the owner-readable `.env` file at the end.
Caddy forwards the public realm, resources and JavaScript assets to Keycloak. It returns 404 for
`/admin` and `/realms/master`; the Keycloak administrator API is reachable only from the internal
container network. The application and Keycloak have no direct host port in this installation.
Public mode needs only TCP port 4020 through the host firewall. Local mode exposes only
`127.0.0.1:4020`; use a browser on the server or `ssh -L 4020:127.0.0.1:4020 user@server` from
another computer. No secret value is printed. Database and Mailpit ports remain on loopback. The installer waits for `/readyz` through the published Caddy
port before reporting success; if the gateway fails, it prints its recent logs.

### Serve a macOS release from the local console

In **Devices → Download agent**, **macOS ZIP** serves the current Community release
together with the signed-in organization's provisioning file. Confirm the public
HTTPS agent URL and use an individual session with installer management permission
and a second factor verified in the last five minutes.

1. Verify the final Apple package, its Developer ID Installer signature, notarization
   and supported architectures in the release process. Obtain its signed Milvago
   macOS source manifest from the release signer.
2. Set `MILVAGO_UPDATE_PUBLIC_KEY` to the base64 Ed25519 public key for that
   release signer. Place `milvago-community-<version>-macos.pkg` in
   `.local/installers/`, mounted read-only as `/installers` in Compose. Install
   the signed manifest as `community-macos-<version>-source.json`.
3. Make a regular-file copy of the same signed envelope in that directory and
   atomically rename the copy to `community-macos-current-source.json`. The
   server process needs read access. The directory and files must have group and
   other write permissions disabled. Use independent regular files for both
   manifest names.

An authorized console session can download the signed standalone PKG through
`GET /api/installer/macos/standalone`. It contains no organization credentials.
For the enrollment ZIP, the console sends `POST /api/installer/macos/package`. The server verifies the
manifest signature, edition, expiry, exact package size and SHA-256 before
preparing the ZIP. Allow sufficient temporary storage for concurrent archives.
From the server source directory, build the offline manifest tool with
`go build -o macos-installer-manifest ./cmd/macos-installer-manifest`. Use the
SHA-256 recorded when verifying the final Apple package. Set `PKG` to the path of
that file, `VERSION` to the enclosed agent version, and `EXPIRES` to the UTC
deadline in RFC 3339 format.

```sh
./macos-installer-manifest prepare -edition community -version "$VERSION" \
  -expires "$EXPIRES" -sha256 "$SHA256" < "$PKG" > manifest.message
```

Have the release signer sign the exact binary contents of `manifest.message`
with Ed25519. Set `SIGNATURE` to the standard base64 encoding of the detached
64-byte signature. Use the same package and metadata to generate the signed
manifest in a staging directory before promotion.

```sh
./macos-installer-manifest seal -edition community -version "$VERSION" \
  -expires "$EXPIRES" -sha256 "$SHA256" -public-key "$MILVAGO_UPDATE_PUBLIC_KEY" \
  -signature "$SIGNATURE" < "$PKG" > "community-macos-$VERSION-source.json"
```

To offer that PKG to enrolled Macs through the device update policy, run both
`prepare` and `seal` a second time with `-update-campaign` and the same package,
edition, version, expiry and SHA-256. Have the offline signer sign the new
message and pass its detached signature to this second `seal`. In the installer
directory, atomically publish the resulting envelope as
`community-macos-update.json`. Keep the verified current source manifest and
its package available. Devices receive the offer only within their rollout
percentage and while the version is enabled. The device detail page shows the
offered version alongside the version last reported by the running agent.
Place both offline-signed schema 2 runtime manifests in the same directory
before promoting a campaign. Use `community-macos-<version>-runtime-aarch64-apple-darwin.json`
and `community-macos-<version>-runtime-x86_64-apple-darwin.json`.
An enrolled Mac requests its architecture at the same authenticated artifact
URL with the `X-Milvago-Runtime-Target` header. A paused or ineligible campaign
also withdraws access to its runtime manifest.

On the offline signing workstation, follow the [manifest renewal procedure](scripts/renew-macos-manifests.md)
to renew an approved campaign before expiry. Transfer each verified generation
through the release process. Keep all private signing material off this server.

On a local Docker Desktop test instance, publish the gateway only on 127.0.0.1.
Set `MILVAGO_LOCAL_MACOS_ENROLLMENT=1` on the application and confirm the same
HTTPS localhost origin in the application settings and APP_URL. When the
organization has disabled login MFA, a password-authenticated instance owner
can download a ZIP carrying a ten-minute ticket for one Mac on the selected
release. Exact installation retries can recover the same device. The reusable
organization key stays on the server. If the PKG already staged this version,
resume provisioning from those files instead of running the PKG a second time.

Keep the downloaded ZIP and its `milvago-provision.json` private. With no current
verified release the console reports that the package is unavailable. Production
installation and enrollment on Mac still require native qualification.

HTTP on a LAN is intended for trusted test networks; use an HTTPS reverse proxy or gateway for
broader access. The front proxy must preserve the Host header and send `X-Forwarded-Proto: https`.
The installed profile runs Keycloak with `start` in production mode behind that proxy.

Mailpit is disabled by default in the installed profile. It is available only through the
`development-mail` profile when deliberately needed for development and is not a production mail
service. Configure and send a test message through a real SMTP server during setup or later in
**Administration > Settings** before depending on member invitations or password-reset email. Those
messages are unavailable without SMTP. On every installer run, an already-running development
Mailpit service is stopped without deleting its captured messages. The installer removes only the
factory SMTP configuration (`mail:1025`, `no-reply@milvago.test`) and preserves operator-configured
SMTP settings.

The gateway and development-mail containers run as `65532:65532` with all Linux capabilities
dropped; the gateway adds only the capability required to bind its port. Use a dedicated
sudo-capable installation account that is not in the `docker` group, and keep volume ownership
specific to its service. This installation does not promise rootless Docker. Docker `userns-remap`
is not enabled or qualified: test host-network readiness probing and volume ownership before
enabling it.

## Updating an existing installation

Back up the existing database and `.env`, then rerun the public installer with the Linux
account used for the original installation:

```bash
curl -fsSL https://get.milvago.ai | bash
```

The default directory is `~/milvago-community`. For an installation in a custom directory,
use its existing absolute path:

```bash
curl -fsSL https://get.milvago.ai | MILVAGO_DIR='/absolute/path/to/milvago-community' bash
```

Leaving `MILVAGO_PUBLIC_URL` unset and pressing Enter (or running without a
terminal) reuses the URL already confirmed in the database. The new release's verified application
image replaces the previous application image; the existing checkout, base Compose file, secrets
and database volume are preserved. A database container removed by `docker compose down` is
recreated against the configured volume before the stored URL is read. Generated installer Compose
and gateway files are regenerated.
An explicit `MILVAGO_PUBLIC_URL=''` still requests localhost. If a supplied or entered URL,
including a switch between local and public mode, conflicts with the confirmed URL, the installer
stops rather than silently changing it. An unreadable or incomplete existing database stops the
update; restore it rather than substituting a new URL. Change the URL in **Administration > Settings**;
this updates the console redirect and Keycloak through its private API. Already enrolled agents
retain their prior URL and must be re-enrolled to move.

If the final setup-wizard step returns `502` after an installation made with an earlier installer, rerun the current installer with the same public URL. It repairs the four required Keycloak service-account roles: `manage-clients`, `view-clients`, `manage-identity-providers`, and `view-identity-providers`; it does not grant `realm-admin`. The rerun preserves the database and existing accounts. A `502` can have other causes, so inspect the application and gateway logs when it persists after the rerun.

## Database connection budget

Each application process uses separate pools: up to 16 ingestion connections, 4 console
connections and 8 control connections, for a total of 28. Authentication, policy and readiness
use control connections even when event ingestion and console reads saturate their pools.
Dedicated maintenance and export processes each use up to 4 connections. Migration and identity
connections are separate. Budget all replicas and services against PostgreSQL's `max_connections`.
The projection process uses 2 connections by default, configurable from 2 to 4; its dedicated
PostgreSQL login has a shared ceiling of 4 connections across all projection replicas.

The compact layout uses one API, one maintenance worker, one projection worker and one
partition worker, with Keycloak capped at 16 database connections. Counting the migration's
two transient pools, eight operator connections, three reserved connections and an allowance
of three autovacuum workers gives a conservative budget of 67 against `max_connections=160`.
This is a connection budget, not a fleet-capacity measurement. Additional API replicas,
identity replicas and overlapping replacements need a new budget.

Device HTTP processing is additionally capped at 64 requests per class before
payload decoding. Excess requests receive the same retry response without reading
their body.

The ingestion pool reserves eight simultaneous slots for business event work and
eight for technical reports. Each class admits at most 256 requests, including
active work, with one transaction per device in each API process. Waiting takes
no database connection and lasts at most one second. `503 ingest_busy` carries
`Retry-After: 2`; replay the same batch and identifiers. Shared quotas and live
credential checks still apply.

The supplied API profiles set `MILVAGO_API_CONTROL_CONNECTIONS=8`. Set this variable to an
integer from `1` to `16` in the installation's `.env` file to select another API control budget.
Each connection allocated above 8 to control reduces the ingestion pool by one.
At 14, the API allocates 14 control, 10 ingestion, and 4 console connections.
At 16, it allocates 16 control, 8 ingestion, and 4 console connections.
Control budgets from 14 through 16 reserve 10 admission slots for business requests and 6 for technical requests.
The override takes precedence over `pool_max_conns` without replacing `DATABASE_URL`, credentials,
TLS settings or other URL options. Without this override, the runtime honors the URL pool
limit up to a ceiling of 8. Dedicated maintenance and export processes keep their ceiling of 4
and reject this API-only override. Both `pool_min_conns` and `pool_min_idle_conns` must fit
within the effective control limit or startup fails; ingestion and console pools do not inherit
these minimums. They keep the same restricted database principal and transaction-local tenant isolation.

The installer preserves an existing checkout and its base `compose.yaml`; it regenerates
`.local/generated/compose.private.yaml` and refreshes the managed `compose.compact.yaml`.
The compact overlay separates migration, API and background processes; the API receives no
`MIGRATION_DATABASE_URL`. Put operator customizations in a separate override file.
An image-only upgrade therefore keeps the base file's previous URL parameters; the managed
API budget still takes precedence over its older `pool_max_conns` value. An image upgrade
can therefore increase total connections from the previous shared-pool budget; account for
the new 28-connection application ceiling before starting additional replicas.
The generated override defines the complete projection service and final TCP database health
check even when the preserved base file predates them. Before migration, the installer drains
the old API, maintenance, projection, partition and interrupted migration processes, then provisions a restricted projection login
as the PostgreSQL administrator. Existing login credentials are preserved; an overprivileged
or inherited role stops the upgrade for correction. An existing `.env` receives only a missing
`DB_PROJECTOR_PASSWORD`; session, content and identity keys are retained.

The installer runs `migrate` to completion before starting the new API and consumers.
If it fails, inspect its logs, correct the cause, then rerun the same installer. Keep the
database volume and committed migration checkpoints.

```bash
docker compose -f compose.yaml -f compose.compact.yaml -f .local/generated/compose.private.yaml logs migrate
```

## Build from source

## Requirements

- Docker with Compose v2
- Node.js 22 (for the local initialization script)
- Go 1.27.5 only if you want to run the server suite outside the containers

## 1. Generate a local configuration

```
node scripts/local-init.mjs
```

It writes, once and only if they are absent:

- `.env` — database, identity and cryptographic secrets, all randomly generated
- `.local/generated/realm.json` — the identity realm to import, with no user account in it
- `MILVAGO_SETUP_TOKEN` in `.env` — the one-time token that opens the setup wizard

The Keycloak bootstrap username is `bootstrap-admin`; its
`IDENTITY_ADMIN_PASSWORD` is generated from 32 random bytes. `SESSION_KEY` and
`CONTENT_KEYS` are separate random encryption roots. This stack has no
`ENCRYPTION_KEY` setting. Read their values and `MILVAGO_SETUP_TOKEN` only in the
owner-readable `.env` file.

A second run preserves these values rather than regenerating them, so restarting
never invalidates sessions or sealed content.

### Optional local hybrid pilot

Run `node scripts/local-init.mjs` once before adding these settings to the generated
`.env`. Use a separate private directory outside the checkout. The container
account (UID 65532) must own it (0700) and its regular `channel.json` (0600).
Back up this directory securely with the database before each deployment.

- Persist `MILVAGO_AGENT_CHANNEL_MODE=strict` and `MILVAGO_HYBRID_DIRECTORY` as
  unquoted values, one per line. Use a canonical absolute path without spaces.
  Use `migration` only during an explicit transition for existing agents.
- Supply `MILVAGO_UPDATE_PUBLIC_KEY` and `MILVAGO_PUBLISHER_V2` from the approved
  release configuration. Keep the corresponding private keys offline.
- The initial JSON needs `server_root_der`, `server_der` and `server_pkcs8`
  (base64 DER of the public ML-DSA-87 root, server certificate and its private
  key), `enrollment_listen` and `operational_listen` (e.g. `:4443` and `:4444`),
  and two distinct HTTPS origins in `enrollment_url` and `operational_url`.
  The certificate must cover both hosts. The local overlay binds ports
  4443 and 4444 to loopback. Use `"organizations":[]` only for first issuance.

The start command adds `compose.hybrid.yaml`. The migration job adds an
independent device issuer and policy seed for each missing organization.
The API reads the result read-only. Run the deployment again after adding an
organization. Preserve the populated file on every restart. Replacing it with
the initial template would issue different identities. Stop and restore the
matching backup if the file is lost. After an interrupted run, check the
profile and ensure no migration is running before clearing a stale
`.provision.lock`. Schedule issuer rotation more than 30 days before the
one-year expiry. No release is signed by this job.

## 2. Start the stack

```
node scripts/local-init.mjs --start
```

| Service | Address | Role |
|---|---|---|
| `application` | http://localhost:4020 | Server and console |
| `identity` | http://localhost:4080 | Keycloak, realm `milvago` |
| `mail` | http://localhost:4081 | Mailpit, catches outgoing mail |
| `database` | 127.0.0.1:55432 | PostgreSQL |
| `projector` | No listener | Presence summaries with a restricted database login |
| `partitions` | No listener | Partition preparation and retirement |
| `migrate` | No listener | One-shot storage migration and instance initialization |
| `maintenance` | Internal operational routes only | Retention, cleanup and scheduled maintenance |

The startup helper drains old consumers and provisions the projection login before starting
the updated application. It merges `compose.yaml` with `compose.compact.yaml`, waits for
database and identity readiness, then runs a fresh migration job before starting the API.
Use both Compose files for subsequent manual status, stop or restart commands. For an external database, the database administrator must apply
`deploy/postgres-projector.sql` with the intended role and database names and the dedicated
credential in `MILVAGO_PROJECTOR_PASSWORD`; run the application migration afterwards.
The projector receives no content, session, policy signing or identity administration keys.

Initial storage preparation and upgrades can take longer than a normal restart. Migration has
a 30-minute startup deadline, and the managed installer waits for this phase. If that deadline
is reached, inspect the migration logs and restart with the same configuration: committed
migration checkpoints are retained. Keep every API and storage process on the same release.

Every port is bound to the loopback interface.

## 3. Create the first administrator

Open http://localhost:4020: with no administrator yet, the console shows the setup wizard
instead of the sign-in page. Enter the `MILVAGO_SETUP_TOKEN` value from `.env`, then choose
the administrator account and its password, the second factor, the organization, the e-mail
server (Mailpit answers on host `mail`, port `1025`, no security) and the privacy defaults.
Nothing is saved before the last step. You then sign in with the account you chose, which
becomes the owner. Once an administrator exists the wizard is closed for good and the token
opens nothing; you may remove it from `.env`.

HTTP origins are accepted for testing over a trusted LAN. Use HTTPS through a reverse
proxy or gateway for broader access; session cookies carry `Secure` when the external
application URL uses HTTPS.

## Endpoint agent and browser extension

The new detection catalogue requires catalog engine `0.7.0` in both the agent and browser
extension. Upgrade both together before activating this server's catalogue, including when
the instance retains an older edited catalogue: this server conservatively signs every
catalogue with that minimum. Agent `0.6.4` cannot apply the new catalogue. Its previous cached
catalogue expires; an explicit upgrade-required refusal does not preserve detection forever.
The compatible signed Community agent and extension `0.7.44` are available in the
[public agent release](https://github.com/Milvago-AI/milvago-agent/releases/tag/community-agent-v0.7.44)
and are included in the bundle pinned by the public server installer. Deploy the compatible
agent and extension together on managed devices; updating the server alone does not prove
that those devices have been upgraded.

They live in their own repository. An image built from this source alone serves no extension (`/ext/*` answers `503 extension_unconfigured`) and no installer. The prepared installation script fetches and mounts the signed Community agent bundle separately.

The Linux installation archive and the signed executable update are distinct artifacts. When
upgrading from 0.6.x, run the full Linux installer to update the relay, updater and discovery
service as well. A binary update replaces the core agent executable; it does not install or
upgrade those system services.

Repeated presence writes are coalesced within four seconds while credentials and
status remain checked per request. Retention and expired authentication cleanup
commit at most 5,000 root rows per transaction; dependent rows can also be removed.
Weekly aggregate reports commit one complete week at a time and resume after interruption.
Monitor purge backlog and vacuum activity when reducing retention.

The API prepares bounded routing hints for already approved devices before listening,
so a registered fleet behind one NAT does not reenter anonymous quotas after restart.
Every request still checks the live credential and status. Anonymous quotas and
authorization lifetimes are unchanged. Investigate database access if the five-second
routing initialization fails.

## Upgrading historical storage

Discovery history, Shadow AI events and retained content, health reports and
their inventory observations, and legacy events are partitioned by UTC day. DLP
traces also use UTC daily partitions with their own recorded date. Audit uses
UTC monthly partitions; the partition process prepares the current month and
three months ahead.
Events move together with their dependent data during the migration. Keep the
`partitions` service running;
it prepares seven days ahead with one migration connection and no HTTP listener.
The supplied PostgreSQL command sets `max_locks_per_transaction=1024` and
`max_connections=128`. Plan a database restart when changing these settings,
and budget identity, API, worker and administration connections together.

Tenant transactions and storage jobs use custom PostgreSQL plans so their date
parameters prune historical partitions before relation locks are acquired. This
setting is transaction-local. A heartbeat without detector facts keeps the
connection's normal planning mode. When investigating SQL plans, reproduce the
application's planning mode and inspect relation locks as well as scanned rows.

Back up an existing database before this upgrade and schedule a maintenance
window. The history copy commits bounded batches and resumes after interruption.
Stop all API processes from the previous version, including combined `all` processes, and let their in-flight requests finish before running the migration. Start only the new version after migration succeeds: old and new admission formats must not run together.

Until cutover completes, history accesses may be unavailable. Rerun the migration
against the same database; preserve its volumes and migration state. A missing
daily partition returns `503 storage_not_ready`; the agent must retry its batch.

## Running the tests

```
cd console && npm ci && npm test        # console
cd server && go test ./...              # server, Community edition
```

`docker compose build` runs the console and server suites inside the build itself: an image
is not produced from a red tree.
