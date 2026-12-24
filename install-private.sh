#!/usr/bin/env bash

# Parse the complete installer before starting, including when piped into Bash.
main() {
set -euo pipefail

MILVAGO_RELEASE_VERSION='1.1.0'
SOURCE_COMMIT='@SOURCE_COMMIT@'
IMAGE='@IMAGE@'
BACKUP_IMAGE='@BACKUP_IMAGE@'
BACKUP_NATIVE_DIGEST='@BACKUP_NATIVE_DIGEST@'
IDENTITY_IMAGE='@IDENTITY_IMAGE@'
SOURCE_FILES='@SOURCE_FILES@'

# Release assets contain the exact source commit and signed image digest.
if [[ "$SOURCE_COMMIT" == @* || "$IMAGE" == @* || "$BACKUP_IMAGE" == @* || "$BACKUP_NATIVE_DIGEST" == @* || "$IDENTITY_IMAGE" == @* || "$SOURCE_FILES" == @* ]]; then
  printf 'Error: download install-private.sh from release v%s. This source template is not an installer.\n' "$MILVAGO_RELEASE_VERSION" >&2
  exit 1
fi
if [[ -n "${MILVAGO_VERSION:-}" && "$MILVAGO_VERSION" != "$MILVAGO_RELEASE_VERSION" ]]; then
  printf 'Error: this installer is pinned to %s; requested %s. Download the matching release installer.\n' "$MILVAGO_RELEASE_VERSION" "$MILVAGO_VERSION" >&2
  exit 1
fi
COSIGN_IMAGE='ghcr.io/sigstore/cosign/cosign:v3.1.3@sha256:9e5c2f2edc34351160407ca3416c61855bdf9403c3c5936e0f0be7fc261611b8'
CADDY_IMAGE='caddy:2.11.4-alpine@sha256:6aeddd44c3078b0f9a35206472a11420648a79c184603ef95957d0a20044cb2b'
NODE_IMAGE='node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818'
APT_KEY_SHA256='1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570'
RPM_KEY_SHA256='e6c650e0700b1bf4868b693b30761b926844befc8a0acb7ac0dd9b1faf1b7423'

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
need() { local command_name=$1; command -v "$command_name" >/dev/null 2>&1 || fail "Required command is missing: $command_name"; }
as_root() {
  if (( EUID == 0 )); then "$@"; else sudo "$@"; fi
}
package_manager() {
  if command -v apt-get >/dev/null 2>&1 && command -v apt-cache >/dev/null 2>&1; then
    printf 'apt'
  elif command -v dnf >/dev/null 2>&1; then
    printf 'dnf'
  elif command -v yum >/dev/null 2>&1; then
    printf 'yum'
  else
    fail 'Automatic prerequisite installation requires apt-get, dnf or yum. Install the listed tools with your distribution package manager, then rerun.'
  fi
}

install_packages() {
  local manager package listing name version repository exact arch
  local pins=()
  manager=$(package_manager) || return 1
  if (( EUID != 0 )); then need sudo; sudo -v; fi
  if [[ "$manager" == apt ]]; then
    as_root apt-get update || fail 'Cannot refresh package indexes. Check the distribution repositories and network.'
  else
    need rpm
    arch=$(rpm --eval '%{_arch}')
    [[ "$arch" =~ ^[a-zA-Z0-9_]+$ ]] || fail 'Cannot determine the RPM architecture.'
  fi
  for package in "$@"; do
    exact=''
    if [[ "$manager" == apt ]]; then
      listing=$(LC_ALL=C apt-cache policy "$package") || fail "Cannot resolve package $package."
      while read -r name version repository; do
        if [[ "$name" == Candidate: && "$version" != '(none)' ]]; then
          exact="$package=$version"
          break
        fi
      done <<< "$listing"
    else
      listing=$(LC_ALL=C as_root "$manager" -q list --available "$package.$arch" "$package.noarch") ||
        fail "Cannot resolve package $package. Check enabled distribution repositories."
      while read -r name version repository; do
        if [[ "$name" == "$package.$arch" || "$name" == "$package.noarch" ]]; then
          [[ -n "$version" && -n "$repository" ]] || continue
          exact="$package-$version.${name##*.}"
          break
        fi
      done <<< "$listing"
    fi
    [[ -n "$exact" ]] || fail "No exact package candidate is available for $package on this distribution."
    pins+=("$exact")
  done
  printf 'Installing exact package versions:'
  printf ' %s' "${pins[@]}"
  printf '\n'
  if [[ "$manager" == apt ]]; then
    as_root apt-get install -y --no-install-recommends --no-remove "${pins[@]}" || fail 'Prerequisite package installation failed.'
  else
    as_root "$manager" -y --setopt=install_weak_deps=False install "${pins[@]}" || fail 'Prerequisite package installation failed.'
  fi
}

has_ca_bundle() {
  [[ -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt || -s /etc/ssl/ca-bundle.pem || -s /etc/ssl/cert.pem ]]
}

ensure_prerequisites() {
  [[ "$OSTYPE" == linux* ]] || fail 'This installer requires Linux and Bash.'
  local tool manager
  local packages=() missing=()
  for tool in uname dirname mktemp id mkdir rmdir mv rm cat env chown chmod ln sleep install sha256sum stat readlink timeout sync head od; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
      [[ " ${packages[*]} " == *' coreutils '* ]] || packages+=(coreutils)
    fi
  done
  for tool in tar gzip; do
    if ! command -v "$tool" >/dev/null 2>&1; then missing+=("$tool"); packages+=("$tool"); fi
  done
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing+=('curl or wget'); packages+=(curl)
  fi
  if ! has_ca_bundle; then missing+=('CA certificates'); packages+=(ca-certificates); fi
  if [[ "${host_ip:-}" != 127.0.0.1 && -z "${MILVAGO_HOST_IP:-}" ]] && ! command -v ip >/dev/null 2>&1 && ! command -v hostname >/dev/null 2>&1; then
    manager=$(package_manager) || return 1
    missing+=(ip)
    if [[ "$manager" == apt ]]; then packages+=(iproute2); else packages+=(iproute); fi
  fi
  if (( ${#packages[@]} )); then
    printf 'Missing prerequisites:'; printf ' %s' "${missing[@]}"; printf '\n'
    install_packages "${packages[@]}" || return 1
  fi
  for tool in uname dirname mktemp id mkdir rmdir mv rm cat env chown chmod ln sleep install sha256sum stat readlink timeout sync head od tar gzip; do need "$tool"; done
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || fail 'Package installation did not provide curl or wget.'
  has_ca_bundle || fail 'Package installation did not provide a trusted CA certificate bundle.'
  if [[ "${host_ip:-}" != 127.0.0.1 && -z "${MILVAGO_HOST_IP:-}" ]]; then
    command -v ip >/dev/null 2>&1 || command -v hostname >/dev/null 2>&1 || fail 'Set MILVAGO_HOST_IP or install iproute tools.'
  fi
}

fetch() {
  local url=$1
  local destination=$2
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$destination"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$destination" "$url"
  else
    fail 'curl or wget is required to add the official Docker repository.'
  fi
}
verify_key() {
  local expected=$1
  local file=$2
  printf '%s  %s\n' "$expected" "$file" | sha256sum -c - >/dev/null ||
    fail 'The downloaded Docker repository key has an unexpected SHA-256.'
}

install_apt() {
  need apt-get
  need dpkg
  need sha256sum
  local codename=${VERSION_CODENAME:-}
  [[ -n "$codename" ]] || fail 'Cannot determine the Debian or Ubuntu release.'
  if [[ "$ID" == ubuntu ]]; then
    codename=${UBUNTU_CODENAME:-$codename}
  fi
  local key_file
  key_file=$(mktemp)
  fetch "https://download.docker.com/linux/$ID/gpg" "$key_file"
  verify_key "$APT_KEY_SHA256" "$key_file"
  as_root install -m 0755 -d /etc/apt/keyrings
  as_root install -m 0644 "$key_file" /etc/apt/keyrings/docker.asc
  rm -f -- "$key_file"
  if [[ ! -f /etc/apt/sources.list.d/docker.sources ]]; then
    local source_file
    source_file=$(mktemp)
    cat > "$source_file" <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: $codename
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    as_root install -m 0644 "$source_file" /etc/apt/sources.list.d/docker.sources
    rm -f -- "$source_file"
  fi
  as_root apt-get update
  if (( install_engine )); then
    install_packages docker-ce docker-ce-cli containerd.io docker-compose-plugin
  else
    install_packages docker-compose-plugin
  fi
}

install_dnf() {
  local rpm_manager
  rpm_manager=$(package_manager)
  [[ "$rpm_manager" == dnf || "$rpm_manager" == yum ]] || fail 'Docker RPM installation requires dnf or yum.'
  need rpm
  need sha256sum
  local repo_id repo_release
  if [[ "$ID" == fedora ]]; then
    [[ "${VERSION_ID:-}" =~ ^[0-9]+$ ]] || fail 'Cannot determine the Fedora release.'
    repo_id='fedora'
    repo_release=$VERSION_ID
  else
    local major=${VERSION_ID:-}
    major=${major%%.*}
    [[ "$major" =~ ^(8|9|10)$ ]] ||
      fail "Docker RPM repositories are configured for RHEL-compatible releases 8, 9 and 10 only (detected: ${VERSION_ID:-unknown})."
    case "$ID" in
      rhel|centos|rocky|almalinux|ol) ;;
      *)
        [[ " ${ID_LIKE:-} " == *' rhel '* || " ${ID_LIKE:-} " == *' centos '* ]] ||
          fail "Automatic Docker installation is not supported on ${ID:-unknown}."
        ;;
    esac
    repo_release=$major
    if [[ "$ID" == rhel || "$major" == 8 ]]; then
      repo_id='rhel'
    else
      repo_id='centos'
    fi
  fi
  local key_file
  key_file=$(mktemp)
  fetch "https://download.docker.com/linux/$repo_id/gpg" "$key_file"
  verify_key "$RPM_KEY_SHA256" "$key_file"
  as_root install -m 0755 -d /etc/pki/rpm-gpg
  as_root install -m 0644 "$key_file" /etc/pki/rpm-gpg/RPM-GPG-KEY-milvago-docker
  rm -f -- "$key_file"
  as_root rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-milvago-docker
  if [[ ! -f /etc/yum.repos.d/docker-ce.repo ]]; then
    local repo_file
    repo_file=$(mktemp)
    cat > "$repo_file" <<EOF
[docker-ce-stable]
name=Docker CE Stable
baseurl=https://download.docker.com/linux/$repo_id/$repo_release/\$basearch/stable
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-milvago-docker
EOF
    as_root install -m 0644 "$repo_file" /etc/yum.repos.d/docker-ce.repo
    rm -f -- "$repo_file"
  fi
  if (( install_engine )); then
    install_packages docker-ce docker-ce-cli containerd.io docker-compose-plugin
  else
    install_packages docker-compose-plugin
  fi
}

compose_supports_reset() {
  local probe
  probe=$(mktemp -d "${TMPDIR:-/tmp}/milvago-compose.XXXXXXXX") || return 1
  cat > "$probe/compose.yaml" <<EOF
services:
  probe:
    build: .
    image: $IMAGE
EOF
  cat > "$probe/override.yaml" <<'EOF'
services:
  probe:
    build: !reset null
    ports: !override
      - "127.0.0.1:4021:4020"
EOF
  local status=0
  docker compose -f "$probe/compose.yaml" -f "$probe/override.yaml" config --quiet >/dev/null 2>&1 || status=1
  rm -rf -- "$probe"
  return "$status"
}

start_docker() {
  if command -v systemctl >/dev/null 2>&1; then
    as_root systemctl enable --now docker
  elif command -v service >/dev/null 2>&1; then
    as_root service docker start
  else
    fail 'Docker was installed but no supported service manager could start it.'
  fi
}

run_docker() {
  if (( docker_as_root )); then
    if [[ -n "${DOCKER_CONFIG:-}" ]]; then
      as_root env "DOCKER_CONFIG=$DOCKER_CONFIG" docker "$@"
    else
      as_root docker "$@"
    fi
  else
    docker "$@"
  fi
}

prepare_postgres_operations() {
  local raw
  # Compare encoded bytes: Bash command substitution silently removes NULs.
  raw=$(status=0
    run_docker "${compose[@]}" exec -T --user 999:999 database sh -c '
exec /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin:/usr/lib/postgresql/19/bin HOME=/tmp LC_ALL=C PGCONNECT_TIMEOUT=5 PGPASSWORD="$POSTGRES_PASSWORD" timeout 25 psql -X -w -qAt -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -h 127.0.0.1 -U "${POSTGRES_USER:-postgres}" -d "$1"
' operations-bootstrap milvago < "$root/deploy/postgres-operations.sql" 2>/dev/null | head -c 97 | od -An -v -tx1 | tr -d ' \n' || status=$?
    printf '.';exit "$status") || return 1
  [[ "$raw" == '4d494c5641474f2d504f5354475245532d4f5045524154494f4e532f312072656164790a.' ]]
}

private_ipv4() {
  local address=$1
  [[ "$address" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
  local a b c d
  IFS=. read -r a b c d <<< "$address"
  (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  (( a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ))
}

detect_host_ip() {
  local address=${MILVAGO_HOST_IP:-}
  if [[ -n "$address" ]]; then
    private_ipv4 "$address" || fail 'MILVAGO_HOST_IP must be a private IPv4 address.'
    printf '%s' "$address"
    return
  fi
  if command -v ip >/dev/null 2>&1; then
    local route
    route=$(ip -4 route get 1.1.1.1 2>/dev/null) || route=''
    if [[ "$route" =~ [[:space:]]src[[:space:]]([0-9.]+) ]]; then
      address=${BASH_REMATCH[1]}
    fi
  fi
  if ! private_ipv4 "$address" && command -v hostname >/dev/null 2>&1; then
    local candidate
    for candidate in $(hostname -I 2>/dev/null); do
      if private_ipv4 "$candidate"; then address=$candidate; break; fi
    done
  fi
  private_ipv4 "$address" ||
    fail 'No private IPv4 address was found. Set MILVAGO_HOST_IP to this server LAN address.'
  printf '%s' "$address"
}

inspect_docker_cli() {
  local docker_path
  install_engine=0
  if docker_path=$(command -v docker 2>/dev/null); then
    # Windows PATH interoperability can expose a Docker Desktop shim without WSL integration.
    if [[ "$docker_path" == /mnt/* ]]; then
      fail "The docker command found is Docker Desktop for Windows ($docker_path), not usable from WSL. Enable Docker Desktop > Settings > Resources > WSL integration for this distribution, then rerun."
    fi
    docker --version >/dev/null 2>&1 ||
      fail "The docker command at $docker_path is present but does not run. Repair or remove it, then rerun."
  else
    install_engine=1
  fi
}
# Reject a broken existing CLI before prerequisite or Docker package installation.
inspect_docker_cli

valid_public_origin() {
  local origin=$1
  [[ "$origin" =~ ^[hH][tT][tT][pP][sS]?://[A-Za-z0-9][A-Za-z0-9.-]*(:([0-9]{1,5}))?$ ]] || return 1
  local port=${BASH_REMATCH[2]:-}
  [[ -z "$port" ]] || (( 10#$port >= 1 && 10#$port <= 65535 ))
}
select_public_origin() {
  public_origin_explicit=0
  [[ ! -v MILVAGO_PUBLIC_URL ]] || public_origin_explicit=1
  public_origin=${MILVAGO_PUBLIC_URL:-}
  # Read only from the controlling terminal, never from the piped script.
  if [[ -z "$public_origin" && ! -v MILVAGO_PUBLIC_URL ]] && { : </dev/tty; } 2>/dev/null; then
    printf 'Enter the public browser URL, or press Enter to keep an existing confirmed URL (localhost on first install).\n' >&2
    read -r -p 'Milvago public URL [existing URL or http://localhost:4020]: ' public_origin </dev/tty ||
      fail 'Cannot read the URL. Set MILVAGO_PUBLIC_URL explicitly (empty for localhost).'
    [[ -z "$public_origin" ]] || public_origin_explicit=1
  fi
  public_origin=${public_origin:-http://localhost:4020}
  public_origin=${public_origin%/}
  valid_public_origin "$public_origin" || fail 'Enter an HTTP or HTTPS URL with a host and optional port, without a path, query or fragment.'
}
select_host_binding() {
  host_ip=''
  case "${public_origin,,}" in
    http://localhost:4020|http://127.0.0.1:4020) host_ip=127.0.0.1 ;;
    *) ;; # any other origin is served on the detected address
  esac
  ensure_prerequisites
  [[ -n "$host_ip" ]] || host_ip=$(detect_host_ip)
}
reuse_stored_public_origin() {
  local confirmed_origin=$1
  [[ -n "$confirmed_origin" ]] || return 0
  valid_public_origin "$confirmed_origin" || fail 'The stored public URL is invalid.'
  if (( public_origin_explicit )); then
    [[ "$public_origin" == "$confirmed_origin" ]] ||
      fail "The instance already uses $confirmed_origin. Rerun with that URL; change a configured instance URL in Administration > Settings."
  elif [[ "$public_origin" != "$confirmed_origin" ]]; then
    public_origin=$confirmed_origin
    select_host_binding
  fi
}
resolve_database_container() {
  local database_container
  database_container=$(run_docker compose -f compose.yaml ps -a -q database) || fail 'The database container could not be inspected.'
  if [[ -z "$database_container" ]]; then
    # Recreate a removed container against the configured, preserved volume.
    # Never publish the base Compose database port while inspecting its data.
    run_docker compose -f compose.yaml -f - create --no-recreate --no-build database <<'DATABASE_CHECK' >/dev/null || fail 'The database container could not be prepared.'
services:
  database:
    ports: !reset []
DATABASE_CHECK
    database_container=$(run_docker compose -f compose.yaml ps -a -q database) || fail 'The prepared database container could not be inspected.'
  fi
  [[ -n "$database_container" ]] || fail 'The database container could not be identified.'
  printf '%s' "$database_container"
}
read_stored_public_origin() {
  local existing_database=$1 ready=0 schema_state origin_row attempt
  [[ -n "$existing_database" ]] || fail 'The database container must be identified before reading its configuration.'
  run_docker start "$existing_database" >/dev/null || fail 'The existing database could not start.'
  for attempt in {1..90}; do
    if run_docker exec "$existing_database" pg_isready -h 127.0.0.1 -U postgres -d milvago >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
  done
  (( ready )) || fail 'The existing database did not become ready; its configuration was not read.'
  schema_state=$(run_docker exec -e PGCONNECT_TIMEOUT=5 -e 'PGOPTIONS=-c statement_timeout=5000' "$existing_database" \
    psql -X -v ON_ERROR_STOP=1 -U postgres -d milvago -At -c \
    "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=to_regclass('public.app_config') AND relkind='r') THEN 'configured'
     WHEN NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_(toast|temp)') THEN 'empty'
     ELSE 'incomplete' END" 2>/dev/null) || fail 'The existing database schema could not be inspected.'
  case "$schema_state" in
    empty) return 0 ;; # A successfully inspected database with no user relations is first-run bootstrap.
    configured) ;;
    *) fail 'The existing database schema is incomplete; restore it before updating.' ;;
  esac
  origin_row=$(run_docker exec -e PGCONNECT_TIMEOUT=5 -e 'PGOPTIONS=-c statement_timeout=5000' "$existing_database" \
    psql -X -v ON_ERROR_STOP=1 -U postgres -d milvago -At -c \
    "SELECT CASE WHEN public_url_confirmed THEN 'confirmed:'||public_url ELSE 'unconfirmed' END FROM public.app_config WHERE singleton" \
    2>/dev/null) || fail 'The existing public URL could not be read.'
  case "$origin_row" in
    unconfirmed) return 0 ;;
    confirmed:*)
      origin_row=${origin_row#confirmed:}
      valid_public_origin "$origin_row" || fail 'The stored public URL is invalid.'
      printf '%s' "$origin_row"
      ;;
    *) fail 'The existing application configuration is missing or invalid.' ;;
  esac
}
select_public_origin
select_host_binding

umask 077
stage=''
auth_dir=''
installer_lock=''
installer_lock_identity=''
installer_lock_pid=''
installer_lock_nonce=''
backup_install_started=0
trusted_install_parent() {
  local directory=$1 metadata owner mode
  while :; do
    [[ -d "$directory" && ! -L "$directory" ]] || return 1
    metadata=$(stat -c '%u:%a' -- "$directory") || return 1
    [[ "$metadata" =~ ^([0-9]+):([0-7]{3,4})$ ]] || return 1
    owner=${BASH_REMATCH[1]}
    mode=$((8#${BASH_REMATCH[2]}))
    [[ "$owner" == 0 || "$owner" == "$EUID" ]] || return 1
    (( (mode & 0022) == 0 || (mode & 01000) != 0 )) || return 1
    [[ "$directory" != / ]] || return 0
    directory=${directory%/*}
    [[ -n "$directory" ]] || directory=/
  done
}
trusted_install_directory() {
  local directory=$1 mode
  trusted_install_parent "$directory" || return 1
  mode=$(stat -c '%a' -- "$directory") || return 1
  [[ "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 0022) == 0 ))
}
acquire_installer_lock() {
  local target=$1 parent existing nonce
  [[ "$target" == /* && "$target" != / && "$target" != *$'\n'* && "$target" != *$'\r'* \
    && "$(readlink -m -- "$target")" == "$target" ]] || return 1
  parent=${target%/*}
  [[ -n "$parent" ]] || parent=/
  existing=$parent
  while [[ ! -e "$existing" && ! -L "$existing" ]]; do existing=${existing%/*}; [[ -n "$existing" ]] || existing=/; done
  trusted_install_parent "$existing" || return 1
  mkdir -p -- "$parent" || return 1
  trusted_install_parent "$parent" || return 1
  [[ ! -e "$target" ]] || trusted_install_directory "$target" || return 1
  local candidate="$parent/.${target##*/}.milvago-install.lock"
  read -r nonce < /proc/sys/kernel/random/uuid || return 1
  nonce=${nonce//-/}
  [[ "$nonce" =~ ^[a-f0-9]{32}$ && ! "$nonce" =~ ^0+$ ]] || return 1
  mkdir -m 0700 -- "$candidate" 2>/dev/null || return 1
  installer_lock=$candidate
  installer_lock_identity=$(stat -c '%d:%i' -- "$candidate") || return 1
  installer_lock_pid=$BASHPID
  installer_lock_nonce=$nonce
  (umask 077;set -o noclobber; printf '%s %s\n' "$installer_lock_pid" "$installer_lock_nonce" > "$candidate/owner") || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "$candidate/owner" "$candidate" "$parent" || return 1
}
trusted_installer_file() {
  local path=$1 metadata owner mode
  [[ -f "$path" && ! -L "$path" ]] || return 1
  trusted_install_directory "${path%/*}" || return 1
  metadata=$(stat -c '%u:%a:%h' -- "$path") || return 1
  [[ "$metadata" =~ ^([0-9]+):([0-7]{3,4}):1$ ]] || return 1
  owner=${BASH_REMATCH[1]}
  mode=$((8#${BASH_REMATCH[2]}))
  [[ "$owner" == 0 || "$owner" == "$EUID" ]] || return 1
  (( (mode & 0022) == 0 ))
}
trusted_install_tree_directory() {
  local directory=$1 entry bytes
  trusted_install_directory "$directory" || return 1
  for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    (( ++trusted_tree_entries <= 1024 )) || return 1
    [[ ! -L "$entry" ]] || return 1
    if [[ -d "$entry" ]]; then
      trusted_install_tree_directory "$entry" || return 1
    else
      trusted_installer_file "$entry" || return 1
      bytes=$(stat -c '%s' -- "$entry") || return 1
      [[ "$bytes" =~ ^[0-9]{1,8}$ ]] || return 1
      (( bytes <= 4194304 )) || return 1
      (( trusted_tree_bytes += bytes, trusted_tree_bytes <= 16777216 )) || return 1
    fi
  done
}
trusted_install_tree() {
  local trusted_tree_entries=0 trusted_tree_bytes=0
  trusted_install_tree_directory "$1"
}
release_installer_lock() {
  [[ -n "$installer_lock" ]] || return 0
  local owner="$installer_lock/owner" metadata expected entry
  [[ "${installer_lock_pid:-}" =~ ^[1-9][0-9]*$ && "$BASHPID" == "$installer_lock_pid" \
    && "${installer_lock_nonce:-}" =~ ^[a-f0-9]{32}$ && ! "$installer_lock_nonce" =~ ^0+$ ]] || return 1
  expected="$installer_lock_pid $installer_lock_nonce"
  [[ -d "$installer_lock" && ! -L "$installer_lock" \
    && "$(stat -c '%d:%i' -- "$installer_lock")" == "$installer_lock_identity" \
    && "$(stat -c '%u:%a' -- "$installer_lock")" == "$EUID:700" \
    && -f "$owner" && ! -L "$owner" ]] || return 1
  metadata=$(stat -c '%u:%a:%h:%s' -- "$owner") || return 1
  [[ "$metadata" == "$EUID:600:1:$((${#expected} + 1))" && "$(< "$owner")" == "$expected" ]] || return 1
  # A pending worker receipt must not lose its owner marker during rmdir failure.
  # Only the acquiring process may close a fully quiescent installation lock.
  for entry in "$installer_lock"/* "$installer_lock"/.[!.]* "$installer_lock"/..?*;do
    [[ -e "$entry" || -L "$entry" ]] || continue
    [[ "$entry" == "$owner" ]] || return 1
  done
  rm -- "$owner" && rmdir -- "$installer_lock" || return 1
  timeout --signal=TERM --kill-after=2 10 sync -- "${installer_lock%/*}" || return 1
  installer_lock=''
  installer_lock_pid=''
  installer_lock_nonce=''
}
@SOURCE_BOOTSTRAP_WORKERS@

cleanup() {
  local failed=0
  if declare -F mvn_cleanup >/dev/null;then mvn_cleanup || failed=1;fi
  if declare -F mvi_attach_cleanup >/dev/null;then mvi_attach_cleanup || failed=1;fi
  if (( backup_install_started )); then mvb_cleanup || failed=1
  elif [[ -n "${mvb_journal_directory:-}" ]];then mvb_worker_journal_cleanup && mvb_worker_journal_close || failed=1;fi
  if (( failed == 0 ));then
    if [[ -n "$stage" && -d "$stage" ]]; then rm -rf -- "$stage" || failed=1; fi
  fi
  if [[ -n "$auth_dir" && -d "$auth_dir" ]]; then rm -rf -- "$auth_dir" || failed=1; fi
  # Keep the outer lock if a backup worker could not be contained.
  if (( failed == 0 )); then release_installer_lock || failed=1; fi
  return "$failed"
}
trap 'installer_exit_status=$?; cleanup || installer_exit_status=1; exit "$installer_exit_status"' EXIT
trap 'exit 1' HUP INT TERM
base_checkout() {
  local checkout=$1
  [[ -f "$checkout/compose.yaml" && -f "$checkout/scripts/local-init.mjs" && -f "$checkout/cosign.pub" ]]
}
complete_checkout() {
  local checkout=$1
  [[ -f "$checkout/compose.yaml" && -f "$checkout/compose.compact.yaml" && -f "$checkout/scripts/compact-runtime.mjs" && -f "$checkout/scripts/postgres-operations.mjs" && -f "$checkout/deploy/postgres-operations.sql" && -f "$checkout/scripts/identity-storage-model.mjs" && -f "$checkout/scripts/local-init.mjs" && -f "$checkout/scripts/projection-credentials.mjs" && -f "$checkout/scripts/projection-database.mjs" && -f "$checkout/deploy/postgres-projector.sql" && -f "$checkout/cosign.pub" ]] || return 1
  local relative
  for relative in compose.yaml compose.compact.yaml scripts/compact-runtime.mjs scripts/postgres-operations.mjs deploy/postgres-operations.sql scripts/identity-storage-model.mjs scripts/local-init.mjs scripts/identity-flows.mjs scripts/projection-credentials.mjs scripts/projection-database.mjs deploy/postgres-init.sh deploy/postgres-projector.sql cosign.pub deploy/theme/milvago/login/theme.properties deploy/theme/milvago/email/theme.properties; do
    trusted_installer_file "$checkout/$relative" || return 1
  done
  trusted_install_tree "$checkout/deploy/theme/milvago" || return 1
  for relative in scripts/pgbackrest-policy.mjs scripts/backup-deployment.mjs scripts/backup-authentication.mjs scripts/backup-runtime.mjs scripts/local-backup-startup.mjs scripts/backup-install-input.mjs scripts/backup-install-state.mjs scripts/backup-install.sh scripts/backup-install-workers.sh compose.backup.yaml deploy/postgres-backup-auth-prepare.sh deploy/postgres-backup-auth-preflight.sql deploy/postgres-backup-auth-check.sql deploy/postgres-backup-hba.conf deploy/postgres-backup-ident.conf deploy/postgres-backup-role.sql; do
    trusted_installer_file "$checkout/$relative" || return 1
  done
}
refuse_unhandled_backups() {
  local checkout=$1 name
  for name in backup-deployment.json backup-initialized.json; do
    if [[ -e "$checkout/.local/generated/$name" || -L "$checkout/.local/generated/$name" ]]; then
      fail 'This instance has managed backups. Use its backup-aware startup path until production backup upgrade support is available.'
    fi
  done
}
script_root=''
script_file=${BASH_SOURCE[0]:-}
if [[ -n "$script_file" && -f "$script_file" ]]; then
  script_root=$(CDPATH= cd -- "$(dirname -- "$script_file")" && pwd -P)
fi
if [[ -n "${MILVAGO_DIR:-}" ]]; then
  root=$MILVAGO_DIR
elif [[ -n "$script_root" ]] && base_checkout "$script_root"; then
  root=$script_root
else
  root="$HOME/milvago-community"
fi
[[ "$root" == /* ]] || fail 'MILVAGO_DIR must be an absolute path.'
acquire_installer_lock "$root" || fail 'The installation directory cannot be locked safely. Check for another installer or a stale lock before retrying.'
refuse_unhandled_backups "$root"
if base_checkout "$root"; then
  for preserved in compose.yaml cosign.pub deploy/postgres-init.sh; do
    trusted_installer_file "$root/$preserved" || fail 'An operator-managed installation file is unsafe. Restore its ownership, permissions and regular-file identity before continuing.'
  done
fi
backup_install_enabled=0
backup_install_state="$root/.local/production-backup"
if [[ -v MILVAGO_BACKUP_CLIENT_FILE || -v MILVAGO_BACKUP_GENERATION || -e "$backup_install_state" || -L "$backup_install_state" ]]; then
  backup_install_enabled=1
fi
if [[ -v MILVAGO_BACKUP_CLIENT_FILE && -z "$MILVAGO_BACKUP_CLIENT_FILE" ]]; then
  fail 'MILVAGO_BACKUP_CLIENT_FILE must name a private client configuration file.'
fi

needs_source=0
if base_checkout "$root"; then
  # Refresh downloaded releases; a complete local checkout must still match
  # every managed helper and verification key pinned by this rendered script.
  if [[ "$script_root" != "$root" ]] || ! complete_checkout "$root"; then needs_source=2; fi
elif ! complete_checkout "$root"; then
  [[ ! -e "$root" ]] ||
    fail "The installation directory is incomplete: $root. Set MILVAGO_DIR to a new absolute path or restore this checkout."
  needs_source=1
fi

install_compose=0
if (( install_engine )) || ! docker compose version >/dev/null 2>&1 || ! compose_supports_reset; then
  install_compose=1
fi
if (( install_engine || install_compose )); then
  if (( install_engine )); then
    printf 'Installing Docker Engine and Compose from the official repository...\n'
  else
    printf 'Installing Docker Compose from the official repository...\n'
  fi
  . /etc/os-release
  case "${ID:-unknown}" in
    ubuntu|debian) installer=install_apt ;;
    fedora|rhel|centos|rocky|almalinux|ol) installer=install_dnf ;;
    *)
      if [[ " ${ID_LIKE:-} " == *' rhel '* || " ${ID_LIKE:-} " == *' centos '* ]]; then
        installer=install_dnf
      else
        fail "Automatic Docker installation is not supported on ${ID:-unknown}. Install Docker Engine and Compose with the distribution's package manager."
      fi
      ;;
  esac
  missing_tools=()
  for tool in sha256sum install head od; do
    command -v "$tool" >/dev/null 2>&1 || missing_tools+=("$tool")
  done
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing_tools+=('curl or wget')
  fi
  if (( install_engine )) &&
    ! command -v systemctl >/dev/null 2>&1 &&
    ! command -v service >/dev/null 2>&1; then
    missing_tools+=('systemctl or service')
  fi
  if (( EUID != 0 )); then
    command -v sudo >/dev/null 2>&1 || missing_tools+=(sudo)
  fi
  (( ${#missing_tools[@]} == 0 )) ||
    fail "Docker package installation needs missing host tools: ${missing_tools[*]}."
  if (( EUID != 0 )); then sudo -v; fi
  "$installer"
  need docker
  docker compose version >/dev/null 2>&1 || fail 'The Docker Compose plugin did not install correctly.'
  if (( install_engine )); then start_docker; fi
fi

docker_as_root=0
if ! docker info >/dev/null 2>&1; then
  if (( EUID != 0 )); then need sudo; sudo -v; fi
  if as_root docker info >/dev/null 2>&1; then
    docker_as_root=1
  else
    start_docker
    if docker info >/dev/null 2>&1; then
      docker_as_root=0
    elif as_root docker info >/dev/null 2>&1; then
      docker_as_root=1
    else
      fail 'Docker Engine is unavailable after installation or startup.'
    fi
  fi
fi
run_docker compose version >/dev/null 2>&1 || fail 'Docker Compose is unavailable.'
compose_supports_reset || fail 'Docker Compose cannot process the required !reset and !override configuration.'

# The rendered verifier is independent of every file in the incoming source.
mvb_engine=(docker)
if (( docker_as_root && EUID != 0 ));then mvb_engine=(sudo env "DOCKER_CONFIG=${DOCKER_CONFIG:-$HOME/.docker}" docker);fi
mvb_state=''
run_docker pull "$NODE_IMAGE" >/dev/null || fail 'The pinned source verification runtime could not be pulled.'
parent=$(dirname -- "$root")
mkdir -p -- "$parent"
stage=$(mktemp -d "$parent/.milvago-source.XXXXXXXX")
mkdir -- "$stage/source"
cat > "$stage/source-program.mjs" <<'MILVAGO_PUBLIC_SOURCE_NODE_1'
@SOURCE_BOOTSTRAP_NODE@
MILVAGO_PUBLIC_SOURCE_NODE_1
if (( needs_source ));then
  printf 'Fetching and verifying the pinned Community installation assets...\n'
  public_source_worker download || fail 'The pinned installation assets could not be downloaded and verified.'
  complete_checkout "$stage/source" || fail 'The verified Community source is incomplete.'
  if (( needs_source == 2 ));then
    public_source_worker refresh || fail 'Managed installation helpers could not be refreshed safely.'
  else
    mv -- "$stage/source" "$root"
  fi
fi
if ! public_source_worker verify;then
  (( needs_source == 0 )) || fail 'Managed installation helpers or the image verification key differ from this release.'
  printf 'Refreshing managed installation assets to the pinned release...\n'
  public_source_worker download || fail 'The pinned installation assets could not be downloaded and verified.'
  complete_checkout "$stage/source" || fail 'The verified Community source is incomplete.'
  public_source_worker refresh || fail 'Managed installation helpers could not be refreshed safely.'
  public_source_worker verify || fail 'Managed installation helpers or the image verification key differ from this release.'
fi
rm -rf -- "$stage"
stage=''
complete_checkout "$root" || fail 'The installation source files are unsafe or incomplete.'
for private_directory in "$root/.local" "$root/.local/generated"; do
  if [[ -e "$private_directory" || -L "$private_directory" ]]; then
    trusted_install_directory "$private_directory" || fail 'An installation configuration directory is unsafe.'
  fi
done
for private_file in "$root/.env" "$root/.local/generated/realm.json"; do
  if [[ -e "$private_file" || -L "$private_file" ]]; then
    trusted_installer_file "$private_file" || fail 'An installation configuration file is unsafe.'
  fi
done
[[ -e "$root/.env" && -f "$root/.local/generated/realm.json" ]] ||
  [[ ! -e "$root/.env" && ! -e "$root/.local/generated/realm.json" ]] ||
  fail 'Local configuration is incomplete; restore the matching .env and realm.json files before continuing.'

auth_dir=$(mktemp -d "${TMPDIR:-/tmp}/milvago-ghcr.XXXXXXXX")
original_docker_config=${DOCKER_CONFIG:-$HOME/.docker}
if [[ -d "$original_docker_config/cli-plugins" ]]; then
  plugin_dir=$(CDPATH= cd -- "$original_docker_config/cli-plugins" && pwd -P)
  ln -s -- "$plugin_dir" "$auth_dir/cli-plugins"
fi
export DOCKER_CONFIG="$auth_dir"

UPDATE_PUBLIC_KEY='14ER8eA7zpdlVLLgL+7CPce5eka1Eqmp8Tmz2mUJxmg='
mkdir -p -- "$root/.local/generated"
cat > "$root/.local/generated/fetch-agent-release.mjs" <<'NODE'
import { createHash, createPublicKey, verify } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = '/work';
const target = join(root, '.local/installers');
const expectedArchive = '045fa04d5019b9b4d999ea37f4157c3fb1a60720fb4f4b4721cfe8a7b420d6d6';
const expectedArchiveSize = 27613801;
const expected = {
  "windows": {
    "name": "milvago-community-0.7.44-windows.msi",
    "size": 11325440,
    "sha256": "60884a56b6b98a913c921ed5d59903cd1376e98eb0f8815e97c32e782012f248",
    "format": "msi",
    "script": {
      "name": "milvago-community-0.7.44-windows-install.ps1",
      "size": 4192,
      "sha256": "2e895526597dfd78013b4b106c773fac1e5cc4814335bd1ad004eb4787a1f3cb"
    }
  },
  "linux": {
    "name": "milvago-community-0.7.44-linux.tar.gz",
    "size": 11880195,
    "sha256": "d7472eb4c5297a2c21840397864c8096c17ae1a05d8bd05f8b1d15c559c90891",
    "format": "binary",
    "update": {
      "name": "milvago-community-0.7.44-linux",
      "size": 12511800,
      "sha256": "3ef60a966ce95448fa2d6bb9d9958d0258d6c40d3de8a714a3a6257243977ead"
    }
  }
};
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const requireValue = (condition, message) => { if (!condition) throw Error(message); };
let stage;
try {
  const response = await fetch('https://github.com/Milvago-AI/milvago-agent/releases/download/community-agent-v0.7.44/community-agent-v0.7.44.tar.gz', {
    redirect: 'manual',
  });
  let archiveResponse = response;
  if (response.status === 302 || response.status === 307) {
    const redirect = new URL(response.headers.get('location'));
    requireValue(redirect.protocol === 'https:' && redirect.hostname === 'release-assets.githubusercontent.com',
      'Unexpected Community agent release redirect');
    archiveResponse = await fetch(redirect, { redirect: 'error' });
  }
  requireValue(archiveResponse.ok, 'Community agent release returned HTTP ' + archiveResponse.status);
  const archive = Buffer.from(await archiveResponse.arrayBuffer());
  requireValue(archive.length === expectedArchiveSize && archive.length < 32 * 1024 * 1024 && digest(archive) === expectedArchive,
    'Community agent archive digest does not match the pinned release');
  stage = mkdtempSync(join(root, '.local/generated/agent-release-'));
  const archivePath = join(stage, 'release.tar.gz');
  const unpacked = join(stage, 'contents');
  mkdirSync(unpacked);
  writeFileSync(archivePath, archive, { mode: 0o600 });
  const tar = spawnSync('tar', ['-xzf', archivePath, '--no-same-owner', '-C', unpacked], { stdio: 'pipe' });
  requireValue(tar.status === 0, 'Community agent archive could not be extracted');
  const files = readdirSync(unpacked).sort();
  const wanted = ['community-linux-update.json', 'community-linux.json', 'community-windows-update.json',
    'community-windows.json', expected.linux.name, expected.linux.update.name, expected.windows.name,
    expected.windows.script.name, 'release-public-key.txt'].sort();
  requireValue(JSON.stringify(files) === JSON.stringify(wanted), 'Community agent archive contains unexpected files');
  const publicKey = readFileSync(join(unpacked, 'release-public-key.txt'), 'utf8').trim();
  requireValue(publicKey === process.env.MILVAGO_UPDATE_PUBLIC_KEY, 'Community update key differs from the pinned key');
  const key = createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKey, 'base64')]),
    format: 'der', type: 'spki',
  });
  for (const [platform, item] of Object.entries(expected)) {
    const artifact = readFileSync(join(unpacked, item.name));
    const updateItem = item.update ?? item;
    const updateArtifact = readFileSync(join(unpacked, updateItem.name));
    const manifest = JSON.parse(readFileSync(join(unpacked, 'community-' + platform + '.json'), 'utf8'));
    const envelope = JSON.parse(readFileSync(join(unpacked, 'community-' + platform + '-update.json'), 'utf8'));
    const payload = Buffer.from(envelope.payload, 'base64');
    const release = JSON.parse(payload);
    requireValue(artifact.length === item.size && digest(artifact) === item.sha256 &&
      manifest.version === '0.7.44' && manifest.artifact === item.name &&
      manifest.size === item.size && manifest.sha256 === item.sha256,
      'Community ' + platform + ' artifact verification failed');
    requireValue(verify(null, payload, key, Buffer.from(envelope.signature, 'base64')) &&
      release.version === '0.7.44' && release.edition === 'community' && release.platform === platform &&
      release.protocol === 2 && release.format === item.format &&
      release.sha256 === updateItem.sha256 && release.size === updateItem.size &&
      release.artifact === '/v2/update/artifact/' + updateItem.sha256 &&
      updateArtifact.length === updateItem.size && digest(updateArtifact) === updateItem.sha256 &&
      Date.parse(release.expires_at) > Date.now(),
      'Community ' + platform + ' update signature or release has expired');
  }
  const script = readFileSync(join(unpacked, expected.windows.script.name));
  const windowsManifest = JSON.parse(readFileSync(join(unpacked, 'community-windows.json'), 'utf8'));
  requireValue(windowsManifest.script === expected.windows.script.name &&
    windowsManifest.script_size === expected.windows.script.size &&
    windowsManifest.script_sha256 === expected.windows.script.sha256 &&
    script.length === expected.windows.script.size && digest(script) === expected.windows.script.sha256,
    'Community Windows deployment script verification failed');
  if (existsSync(target)) {
    requireValue(lstatSync(target).isDirectory() && !lstatSync(target).isSymbolicLink(),
      'Community installer directory is not a regular directory');
  } else mkdirSync(target, { recursive: true });
  chmodSync(target, 0o755);
  for (const name of wanted.filter(name => name !== 'release-public-key.txt')) {
    const next = join(target, '.' + name + '.next');
    copyFileSync(join(unpacked, name), next);
    chmodSync(next, 0o644);
    renameSync(next, join(target, name));
  }
  console.log('Verified Community agent 0.7.44 for Windows and Linux.');
} catch (error) {
  console.error('Error: ' + error.message);
  process.exitCode = 1;
} finally {
  if (stage) rmSync(stage, { recursive: true, force: true });
}
NODE
printf 'Fetching and verifying the public Community agents...\n'
run_docker run --rm --user "$(id -u):$(id -g)" \
    -v "$root:/work:z" -w /work \
    -e "MILVAGO_UPDATE_PUBLIC_KEY=$UPDATE_PUBLIC_KEY" \
    "$NODE_IMAGE" node .local/generated/fetch-agent-release.mjs ||
  fail 'The signed Community agent release could not be prepared. Check network access to GitHub.'

printf 'Verifying the Community image signature...\n'
run_docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$auth_dir:/docker-config:ro,Z" \
  -v "$root/cosign.pub:/cosign.pub:ro,z" \
  -e DOCKER_CONFIG=/docker-config \
  "$COSIGN_IMAGE" verify --key /cosign.pub --insecure-ignore-tlog=true "$IMAGE" >/dev/null ||
  fail 'The image signature could not be verified.'

printf 'Verifying the backup runtime signature and native binary identity...\n'
run_docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$auth_dir:/docker-config:ro,Z" \
  -v "$root/cosign.pub:/cosign.pub:ro,z" \
  -e DOCKER_CONFIG=/docker-config \
  "$COSIGN_IMAGE" verify --key /cosign.pub --insecure-ignore-tlog=true "$BACKUP_IMAGE" >/dev/null ||
  fail 'The backup runtime signature could not be verified.'
run_docker pull "$BACKUP_IMAGE" >/dev/null || fail 'The verified backup runtime could not be pulled.'
[[ "$(run_docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$BACKUP_IMAGE")" == "$SOURCE_COMMIT" ]] ||
  fail 'The backup runtime does not belong to this source release.'
actual_native_digest=$(run_docker run --rm --network=none --read-only --user=65532:65532 \
  --cap-drop=ALL --security-opt=no-new-privileges --memory=64m --memory-swap=64m \
  --cpus=0.5 --pids-limit=16 --ulimit core=0:0 "$BACKUP_IMAGE" binary-digest) ||
  fail 'The backup runtime could not report its native binary identity.'
[[ "$actual_native_digest" == "$BACKUP_NATIVE_DIGEST" ]] || fail 'The backup native binary does not match the release.'

printf 'Verifying the identity storage controller signature...\n'
run_docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$auth_dir:/docker-config:ro,Z" -v "$root/cosign.pub:/cosign.pub:ro,z" -e DOCKER_CONFIG=/docker-config \
  "$COSIGN_IMAGE" verify --key /cosign.pub --insecure-ignore-tlog=true "$IDENTITY_IMAGE" >/dev/null ||
  fail 'The identity storage controller signature could not be verified.'
run_docker pull "$IDENTITY_IMAGE" >/dev/null || fail 'The verified identity storage controller could not be pulled.'
trusted_installer_file "$root/scripts/identity-install.sh" || fail 'The identity installer helper is unsafe or unavailable.'
source "$root/scripts/identity-install.sh"
mvb_engine=(docker)
if (( docker_as_root && EUID != 0 ));then mvb_engine=(sudo env "DOCKER_CONFIG=$DOCKER_CONFIG" docker);fi
mvi_source=$root
mvi_receipts_parent=$installer_lock
mvi_node_image=$NODE_IMAGE
mvi_reference=$IDENTITY_IMAGE
mvi_commit=$SOURCE_COMMIT
mvi_version=$MILVAGO_RELEASE_VERSION
mvi_admit_image || fail 'The authenticated identity controller does not match this release or its required confinement.'
trusted_installer_file "$root/scripts/postgres-native-install.sh" || fail 'The PostgreSQL native installer helper is unsafe or unavailable.'
source "$root/scripts/postgres-native-install.sh"
mvn_owned=0;mvn_attach_pid='';mvn_owns_journal=0
unset mvb_native_support_ready mvb_native_project mvb_native_digest mvn_admitted mvn_installation_id
mvn_source=$root;mvn_receipts_parent=$installer_lock;mvn_node_image=$NODE_IMAGE;mvn_reference=$BACKUP_IMAGE
mvn_image=$(run_docker image inspect --format '{{.Id}}' "$BACKUP_IMAGE") || fail 'The authenticated native support image could not be identified.'

if (( backup_install_enabled )); then
  [[ -f "$root/scripts/backup-install.sh" && ! -L "$root/scripts/backup-install.sh" ]] || fail 'The backup installer helper is unavailable.'
  trusted_installer_file "$root/scripts/backup-install.sh" && trusted_installer_file "$root/scripts/backup-install-workers.sh" || fail 'The backup installer helpers are unsafe or unavailable.'
  [[ -n "$installer_lock" && "$BASHPID" == "$installer_lock_pid" ]] || fail 'The backup installer requires the primary installation lock.'
  source "$root/scripts/backup-install.sh"
  source "$root/scripts/backup-install-workers.sh"
  if [[ ! -e "$root/.local" ]]; then mkdir -m 0700 -- "$root/.local"; fi
  trusted_install_directory "$root/.local" || fail 'The backup configuration parent is unsafe.'
  if [[ ! -e "$backup_install_state" && ! -L "$backup_install_state" ]]; then mkdir -m 0700 -- "$backup_install_state"; fi
  mvb_source=$root
  mvb_state=$backup_install_state
  mvb_receipts_parent=$installer_lock
  mvb_node_image=$NODE_IMAGE
  mvb_client_file=${MILVAGO_BACKUP_CLIENT_FILE:-}
  mvb_authenticated_image=$BACKUP_IMAGE
  export MILVAGO_BACKUP_IMAGE=$BACKUP_IMAGE MILVAGO_BACKUP_RUNTIME_ID=$BACKUP_NATIVE_DIGEST
  mvb_engine=(docker)
  if (( docker_as_root && EUID != 0 )); then mvb_engine=(sudo env "DOCKER_CONFIG=$DOCKER_CONFIG" docker); fi
  mvb_compose=(--project-directory "$root" --env-file "$root/.env" -f "$root/compose.yaml" -f "$root/compose.compact.yaml" -f "$root/compose.backup.yaml" --profile backup --profile backup-prepare --profile backup-observe)
  mvb_lock=''
  backup_install_started=1
fi

if [[ ! -e "$root/.env" ]]; then
  printf 'Generating local configuration...\n'
fi
run_docker run --rm --network none --user "$(id -u):$(id -g)" \
  -v "$root:/work:z" -w /work \
  "$NODE_IMAGE" node scripts/local-init.mjs || fail 'Cannot ensure the dedicated projection credential.'

# Existing configurations may predate the first-run setup token.
run_docker run --rm --network none --user 0 \
  -v "$root/.env:/run/milvago.env:rw,z" "$NODE_IMAGE" node -e '
const fs = require("node:fs");
const { randomBytes } = require("node:crypto");
const path = "/run/milvago.env";
const content = fs.readFileSync(path, "utf8");
const matches = [...content.matchAll(/^MILVAGO_SETUP_TOKEN=([^\r\n]*)/gm)];
if (matches.length > 1) throw new Error("Duplicate MILVAGO_SETUP_TOKEN entries in .env");
if (matches.length === 1 && matches[0][1]) {
  if (!/^[A-Za-z0-9_-]{32,}$/.test(matches[0][1])) {
    throw new Error("MILVAGO_SETUP_TOKEN is invalid in .env");
  }
} else {
  const token = randomBytes(32).toString("base64url");
  const updated = matches.length === 1
    ? content.replace(/^MILVAGO_SETUP_TOKEN=[^\r\n]*/m, "MILVAGO_SETUP_TOKEN=" + token)
    : content + (content.endsWith("\n") ? "" : "\n") + "MILVAGO_SETUP_TOKEN=" + token + "\n";
  fs.writeFileSync(path, updated);
  console.log("Generated the missing setup token in .env.");
}
fs.chmodSync(path, 0o600);
' || fail 'Cannot ensure MILVAGO_SETUP_TOKEN in .env.'

cd "$root"
mvn_compose=(--project-directory "$root" --env-file "$root/.env" -f "$root/compose.yaml" -f "$root/compose.compact.yaml")
mvn_read_project || fail 'The effective PostgreSQL project could not be admitted.'
mvn_prepare || fail 'The authenticated PostgreSQL native bundle could not be prepared; keep traffic closed.'
native_directory="$root/.local/production-postgres"
trusted_install_directory "$root/.local" || fail 'The PostgreSQL native configuration parent is unsafe.'
if [[ ! -e "$native_directory" && ! -L "$native_directory" ]];then mkdir -m 0700 -- "$native_directory";fi
mvn_write_overlay "$native_directory" || fail 'The public PostgreSQL native overlay could not be prepared safely.'
if (( backup_install_enabled )); then
  mvb_compose+=(-f "$mvn_overlay")
  printf 'Preparing managed backups before database configuration inspection...\n'
  mvb_prepare || fail 'Managed backup preparation failed; application startup remains blocked. Preserve the backup configuration and retry with the same release.'
fi
database_id=$(resolve_database_container) || fail 'The database could not be prepared for configuration inspection.'
stored_origin=$(read_stored_public_origin "$database_id") || fail 'The existing configuration could not be read; update stopped.'
reuse_stored_public_origin "$stored_origin"
printf 'Milvago URL: %s\n' "$public_origin"
caddyfile="$root/.local/generated/Caddyfile.private"
cat > "$caddyfile" <<EOF
{
  admin off
  auto_https off
  servers {
    trusted_proxies static private_ranges
    trusted_proxies_strict
  }
}
:8080 {
  # Keycloak administration, the master realm, its account pages and account linking at
  # will: users never operate the identity provider, SSO is configured from the console
  # and second factors are managed from the console profile.
  # A wildcard inside a path pattern stops at a slash, so the account pages (a single-page
  # application and its REST API, any depth) are closed by a pattern instead.
  @private_identity path /admin /admin/* /realms/master /realms/master/*
  @private_account path_regexp (?i)^/realms/[^/]+/(account|broker/[^/]+/link)
  handle @private_identity {
    respond 404
  }
  handle @private_account {
    respond 404
  }
  @identity path /realms /realms/* /resources /resources/* /js /js/*
  handle @identity {
    reverse_proxy identity:8080 {
      header_up -Forwarded
      header_up -X-Forwarded-Prefix
    }
  }
  handle {
    reverse_proxy application:4020
  }
}
EOF
chmod 0644 "$caddyfile"
override="$root/.local/generated/compose.private.yaml"
cat > "$override" <<EOF
x-public-identity-storage: &public-identity-storage
  image: $IDENTITY_IMAGE
  build: !reset null
  user: "65532:65532"
  read_only: true
  cap_drop: [ALL]
  security_opt: !override [no-new-privileges:true]
  restart: "no"
  stdin_open: true
  tty: false
  cpus: 1
  mem_limit: 256m
  memswap_limit: 256m
  pids_limit: 64
  ulimits:
    core: 0
    fsize: 1048576
  tmpfs: !override ["/scratch:rw,nosuid,nodev,noexec,size=32m,uid=65532,gid=65532,mode=0700"]
  volumes: !override [identity-state:/state]
  logging: {driver: none}
  environment: !override
    MILVAGO_IDENTITY_SOURCE_HOST: database
    MILVAGO_IDENTITY_TARGET_HOST: identity-database
    MILVAGO_IDENTITY_INSTANCE: \${MILVAGO_IDENTITY_INSTANCE:?Run node scripts/local-init.mjs}
  networks: !override [default]
services:
  database:
    image: postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
    command: [postgres, -c, max_connections=160, -c, max_locks_per_transaction=1024, -c, multixact_member_buffers=16MB, -c, multixact_offset_buffers=4MB, -c, shared_buffers=1GB, -c, work_mem=16MB, -c, temp_file_limit=256MB, -c, max_wal_size=1GB, -c, wal_compression=lz4, -c, shared_preload_libraries=pg_stat_statements, -c, pg_stat_statements.max=10000, -c, pg_stat_statements.track=all, -c, pg_stat_statements.track_utility=off, -c, pg_stat_statements.track_planning=off, -c, track_io_timing=on, -c, track_wal_io_timing=on, -c, fsync=on, -c, full_page_writes=on, -c, synchronous_commit=on]
    environment:
      PROJECTOR_PASSWORD: \${DB_PROJECTOR_PASSWORD:?Run node scripts/local-init.mjs}
      MILVAGO_IDENTITY_STORAGE: separate
    healthcheck:
      test: [CMD-SHELL, pg_isready -h 127.0.0.1 -U postgres -d milvago]
      interval: 3s
      timeout: 3s
      retries: 30
    volumes:
      - ./deploy/postgres-init.sh:/docker-entrypoint-initdb.d/10-milvago.sh:ro,z
  identity-database:
    image: postgres:19.0-trixie@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
    command: [postgres, -c, max_connections=48]
    security_opt: !override [no-new-privileges:true]
    environment:
      POSTGRES_PASSWORD: \${IDENTITY_DB_ADMIN_PASSWORD:?Run node scripts/local-init.mjs}
      IDENTITY_DB_PASSWORD: \${IDENTITY_DB_PASSWORD:?Run node scripts/local-init.mjs}
    volumes:
      - identity-database:/var/lib/postgresql
      - ./deploy/identity-postgres-init.sh:/docker-entrypoint-initdb.d/10-identity.sh:ro,z
    healthcheck:
      test: [CMD-SHELL, pg_isready -h 127.0.0.1 -U postgres -d milvago_identity]
      interval: 3s
      timeout: 3s
      retries: 30
  identity-storage:
    <<: *public-identity-storage
    command: [check]
  identity-storage-install:
    <<: *public-identity-storage
    command: [install]
    profiles: [identity-install]
  mail:
    profiles: !override [development-mail]
    user: "65532:65532"
    cap_drop: [ALL]
  identity:
    command: [start, --import-realm]
    environment:
      KC_DB: postgres
      KC_DB_URL: jdbc:postgresql://identity-database:5432/milvago_identity
      KC_DB_USERNAME: milvago_identity
      KC_DB_PASSWORD: \${IDENTITY_DB_PASSWORD:?Run node scripts/local-init.mjs}
      KC_HTTP_ENABLED: "true"
      KC_HOSTNAME_STRICT: "true"
      KC_HOSTNAME: $public_origin
      KC_PROXY_HEADERS: xforwarded
    depends_on: !override
      identity-database:
        condition: service_healthy
      identity-storage:
        condition: service_completed_successfully
    ports: !override []
    volumes:
      - ${MILVAGO_REALM_FILE:-./.local/generated/realm.json}:/opt/keycloak/data/import/milvago.json:ro,z
      - ./deploy/theme/milvago:/opt/keycloak/themes/milvago:ro,z
  application:
    build: !reset null
    image: $IMAGE
    environment:
      APP_URL: $public_origin
      PUBLIC_URL: $public_origin
      MILVAGO_API_CONTROL_CONNECTIONS: "\${MILVAGO_API_CONTROL_CONNECTIONS:-8}"
      OIDC_ISSUER: $public_origin/realms/milvago
      MILVAGO_INSTALLER_DIRECTORY: /installers
      MILVAGO_UPDATE_PUBLIC_KEY: $UPDATE_PUBLIC_KEY
      DB_PROJECTOR_ROLE: milvago_projector
    ports: !override []
    volumes:
      - ./.local/installers:/installers:ro,z
  projector:
    build: !reset null
    image: $IMAGE
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp:size=256m]
    cap_drop: [ALL]
    security_opt: !override [no-new-privileges:true]
    stop_grace_period: 15s
    cpus: 1
    mem_limit: 256m
    pids_limit: 64
    environment:
      MILVAGO_ROLE: projector
      PROJECTOR_DATABASE_URL: postgresql://milvago_projector:\${DB_PROJECTOR_PASSWORD:?Run node scripts/local-init.mjs}@database:5432/milvago
      DB_PROJECTOR_ROLE: milvago_projector
      MILVAGO_PROJECTOR_CONNECTIONS: "\${MILVAGO_PROJECTOR_CONNECTIONS:-2}"
      EDITION: community
    depends_on:
      application:
        condition: service_started
  partitions:
    build: !reset null
    image: $IMAGE
  migrate:
    build: !reset null
    image: $IMAGE
    environment:
      APP_URL: $public_origin
      OIDC_ISSUER: $public_origin/realms/milvago
  maintenance:
    build: !reset null
    image: $IMAGE
    environment:
      OIDC_ISSUER: $public_origin/realms/milvago
  gateway:
    image: $CADDY_IMAGE
    user: "65532:65532"
    read_only: true
    tmpfs:
      - /data:uid=65532,gid=65532
      - /config:uid=65532,gid=65532
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    ports:
      - "$host_ip:4020:8080"
    volumes:
      - ./.local/generated/Caddyfile.private:/etc/caddy/Caddyfile:ro,z
    depends_on:
      - identity
      - application
volumes:
  identity-database: {}
  identity-state: {}
EOF

cd "$root"
compose=(compose -f compose.yaml -f compose.compact.yaml -f "$override" -f "$mvn_overlay")
if (( backup_install_enabled )); then
  # The archive command and protected mounts must win over the private override.
  compose+=(-f "$root/compose.backup.yaml" --profile backup --profile backup-prepare --profile backup-observe)
  mvb_compose=("${compose[@]:1}")
  mvb_exec 25 "${compose[@]}" config --format json 2>/dev/null | mvb_node input validate-model ||
    fail 'The final managed backup model is invalid; application startup remains blocked.'
fi
mvn_compose=("${compose[@]:1}")
mvn_verify_model || fail 'The final PostgreSQL native model is invalid; application startup remains blocked.'
realm_file=${MILVAGO_REALM_FILE:-$root/.local/generated/realm.json}
if [[ "$realm_file" != /* ]]; then realm_file="$root/${realm_file#./}"; fi
[[ -f "$realm_file" && ! -L "$realm_file" ]] || fail 'The Keycloak realm file is missing or is a symlink.'
# Keycloak runs as uid 1000 with gid 0. The realm contains client secrets, so
# grant its container group read access without making it world-readable.
run_docker run --rm --network none --user 0 \
  -v "$realm_file:/run/milvago-realm.json:rw,z" "$NODE_IMAGE" node -e '
const fs = require("node:fs");
const path = "/run/milvago-realm.json";
const { uid } = fs.statSync(path);
fs.chownSync(path, uid, 0);
fs.chmodSync(path, 0o640);
' || fail 'Cannot grant Keycloak read access to realm.json.'
run_docker "${compose[@]}" config --quiet || fail 'The private-image Compose configuration is invalid.'
printf 'Pulling the verified image and starting Community...\n'
# Stop an old development mail catcher without removing its captured messages.
run_docker "${compose[@]}" stop mail || fail 'The development mail service could not be stopped.'
run_docker "${compose[@]}" pull application gateway
storage_consumers=(application maintenance projector partitions migrate identity)
available_services=$(run_docker "${compose[@]}" --profile '*' config --services) || fail 'Storage consumers could not be identified.'
for optional_consumer in exports historical-worker historical-maintenance identity-maintenance schema-migrate proxy;do
  if [[ $'\n'"$available_services"$'\n' == *$'\n'"$optional_consumer"$'\n'* ]];then storage_consumers+=("$optional_consumer");fi
done
run_docker "${compose[@]}" --profile '*' stop --timeout 120 "${storage_consumers[@]}" || fail 'The old API, identity and storage consumers could not be drained.'
if (( backup_install_enabled )); then
  run_docker "${compose[@]}" stop --timeout 120 backup-scheduler || fail 'The backup scheduler could not be drained before final database recreation.'
fi
run_docker "${compose[@]}" up -d --no-build --wait --wait-timeout 180 database identity-database || fail 'The two PostgreSQL clusters did not become healthy.'
mvi_compose=("${compose[@]:1}")
mvi_run install || fail 'Identity storage installation failed; keep traffic closed and retry with this release.'
mvi_run check || fail 'Identity storage verification failed; keep traffic closed and retry with this release.'
# The acknowledged jobs were removed after terminal verification. Keycloak may
# start without recreating them only after both controller proofs succeeded.
run_docker "${compose[@]}" up -d --no-deps --no-build --wait --wait-timeout 180 identity || fail 'The verified identity service did not become healthy.'
database_ready=0
for attempt in {1..90}; do
  if run_docker "${compose[@]}" exec -T database pg_isready -h 127.0.0.1 -U postgres -d milvago >/dev/null 2>&1; then database_ready=1; break; fi
  sleep 1
done
(( database_ready )) || fail 'The final PostgreSQL listener did not become ready; role provisioning was not attempted.'
if (( backup_install_enabled )); then
  run_docker "${compose[@]}" up -d --no-deps --no-build backup-scheduler || fail 'The backup scheduler could not restart against the final database configuration.'
fi
run_docker "${compose[@]}" exec -T database sh -c '
set -eu
PGPASSWORD="$POSTGRES_PASSWORD" MILVAGO_PROJECTOR_PASSWORD="$PROJECTOR_PASSWORD" exec psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate \
  --set=projector_role=milvago_projector --set=database_name=milvago
' < "$root/deploy/postgres-projector.sql" || fail 'The restricted projection login could not be provisioned; existing credentials were preserved.'
run_docker "${compose[@]}" exec -T database sh -c '
set -eu
PGPASSWORD="$PROJECTOR_PASSWORD" PGCONNECT_TIMEOUT=5 PGOPTIONS="-c statement_timeout=5000" exec psql -X -w -h 127.0.0.1 -U milvago_projector -d milvago -v ON_ERROR_STOP=1 -At -c "SELECT 1"
' >/dev/null 2>&1 || fail 'The preserved projection login does not accept the configured deployment credential.'
mvn_admit_database milvago milvago_migration milvago_runtime milvago_projector ||
  fail 'PostgreSQL native admission failed; keep traffic closed and retry with the authenticated release.'
[[ "${mvn_admitted:-}" == 1 ]] || fail 'PostgreSQL native admission did not confirm readiness.'
identity_id=$(run_docker "${compose[@]}" ps -q identity)
[[ -n "$identity_id" ]] || fail 'The identity container did not start.'
printf 'Configuring Keycloak redirects and password recovery for %s...\n' "$public_origin"
run_docker run --rm --network "container:$identity_id" --user "$(id -u):$(id -g)" \
  -v "$root/.env:/run/milvago.env:ro,z" -e "MILVAGO_APP_URL=$public_origin" \
  "$NODE_IMAGE" node -e '
(async () => {
  const fs = require("node:fs");
  const line = fs.readFileSync("/run/milvago.env", "utf8").split(/\r?\n/)
    .find((entry) => entry.startsWith("IDENTITY_ADMIN_PASSWORD="));
  const password = line?.slice("IDENTITY_ADMIN_PASSWORD=".length);
  if (!password) throw new Error("IDENTITY_ADMIN_PASSWORD is missing from .env");
  const base = "http://127.0.0.1:8080";
  // Keep the bootstrap form, bearer token and realm updates on the local endpoint.
  const identityRequest = (url, options) => fetch(url, { ...options, redirect: "error" });
  const form = new URLSearchParams({
    grant_type: "password",
    client_id: "admin-cli",
    username: "bootstrap-admin",
    password,
  });
  let tokenResponse;
  let lastStatus = "unreachable";
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      tokenResponse = await identityRequest(base + "/realms/master/protocol/openid-connect/token", {
        method: "POST",
        body: form,
      });
      if (tokenResponse.ok) break;
      lastStatus = "HTTP " + tokenResponse.status;
      if (tokenResponse.status === 400 || tokenResponse.status === 401) {
        const response = await tokenResponse.json().catch(() => ({}));
        throw new Error("Keycloak administrator login rejected (" + lastStatus +
          (typeof response.error === "string" ? ", " + response.error : "") + ")");
      }
    } catch (error) {
      if (error.message.startsWith("Keycloak administrator login rejected")) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  if (!tokenResponse?.ok) throw new Error("Keycloak did not become ready (" + lastStatus +
    "). Check the identity container logs.");
  const accessToken = (await tokenResponse.json()).access_token;
  const headers = { Authorization: "Bearer " + accessToken, Accept: "application/json" };
  const clientsResponse = await identityRequest(base + "/admin/realms/milvago/clients?clientId=milvago-console", { headers });
  if (!clientsResponse.ok) throw new Error("Keycloak client lookup returned HTTP " + clientsResponse.status);
  const clients = await clientsResponse.json();
  const client = clients.find((entry) => entry.clientId === "milvago-console");
  if (!client?.id) throw new Error("The Milvago console client is missing");
  const appURL = process.env.MILVAGO_APP_URL;
  client.redirectUris = [appURL + "/auth/callback"];
  client.webOrigins = [appURL];
  // Keycloak links its own pages here: once an invited account is ready, sign in.
  client.baseUrl = appURL + "/auth/login";
  client.attributes = { ...client.attributes, "post.logout.redirect.uris": appURL + "/*" };
  const update = await identityRequest(base + "/admin/realms/milvago/clients/" + encodeURIComponent(client.id), {
    method: "PUT",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(client),
  });
  if (!update.ok) throw new Error("Keycloak client update returned HTTP " + update.status);
  const call = async (path, method = "GET", body) => {
    const response = await identityRequest(base + "/admin/realms/milvago" + path, {
      method, headers: { ...headers, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) throw new Error("Keycloak " + method + " " + path.split("?")[0] + " returned HTTP " + response.status);
    return response.status === 204 ? null : response.json();
  };
  // basic carries auth_time: without it the console cannot prove how recent a second factor is.
  const basic = (await call("/client-scopes")).find((scope) => scope.name === "basic");
  if (!basic) throw new Error("The Keycloak basic client scope is missing");
  await call("/clients/" + encodeURIComponent(client.id) + "/default-client-scopes/" + encodeURIComponent(basic.id), "PUT");
  // Setup updates client redirects; SSO settings also need identity-provider access.
  const [management, duplicate] = await call("/clients?clientId=milvago-management");
  const [realmManagement] = await call("/clients?clientId=realm-management");
  const validID = (id) => typeof id === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(id);
  if (duplicate || !validID(management?.id) || !validID(realmManagement?.id) ||
      management.clientId !== "milvago-management" || realmManagement.clientId !== "realm-management" ||
      management.id === client.id || management.id === realmManagement.id ||
      management.protocol !== "openid-connect" || management.publicClient !== false ||
      management.serviceAccountsEnabled !== true || management.standardFlowEnabled !== false ||
      management.directAccessGrantsEnabled !== false || management.implicitFlowEnabled !== false) {
    throw new Error("Keycloak management clients are missing or unsafe");
  }
  const serviceAccount = await call("/clients/" + management.id + "/service-account-user");
  if (!validID(serviceAccount?.id) || serviceAccount.username !== "service-account-milvago-management" ||
      (serviceAccount.serviceAccountClientId !== undefined && serviceAccount.serviceAccountClientId !== management.clientId)) {
    throw new Error("Keycloak management service account mismatch");
  }
  // Existing realms are preserved by Keycloak import. Repair only the
  // binding of the management service to the built-in Admin REST scope.
  const scopes = (await call("/client-scopes")).filter((scope) => scope.name === "kc-admin-api");
  if (scopes.length !== 1 || !validID(scopes[0].id) || scopes[0].protocol !== "openid-connect") {
    throw new Error("The Keycloak Admin REST scope is missing or ambiguous");
  }
  const defaultsPath = "/clients/" + management.id + "/default-client-scopes";
  const bound = (items) => items.some((entry) => entry.id === scopes[0].id && entry.name === "kc-admin-api");
  if (!bound(await call(defaultsPath))) {
    await call(defaultsPath + "/" + scopes[0].id, "PUT");
    if (!bound(await call(defaultsPath))) throw new Error("Keycloak management scope was not applied");
  }
  const requiredRoles = ["manage-clients", "view-clients", "manage-identity-providers", "view-identity-providers"];
  const managementRoles = (await call("/clients/" + encodeURIComponent(realmManagement.id) + "/roles"))
    .filter((role) => requiredRoles.includes(role.name));
  if (!requiredRoles.every((name) => managementRoles.some((role) => role.name === name))) {
    throw new Error("Keycloak management roles are missing");
  }
  await call("/users/" + encodeURIComponent(serviceAccount.id) + "/role-mappings/clients/" + encodeURIComponent(realmManagement.id), "POST", managementRoles);
  const realmResponse = await identityRequest(base + "/admin/realms/milvago", { headers });
  if (!realmResponse.ok) throw new Error("Keycloak realm lookup returned HTTP " + realmResponse.status);
  const realm = await realmResponse.json();
  // Remove only the factory mail catcher; preserve operator-configured SMTP.
  const factorySMTP = {host: "mail", port: "1025", from: "no-reply@milvago.test",
    fromDisplayName: "Milvago", auth: "false", ssl: "false", starttls: "false"};
  const smtp = realm.smtpServer || {};
  const factoryMail = Object.entries(factorySMTP).every(([key, value]) => smtp[key] === value) &&
    Object.entries(smtp).every(([key, value]) => Object.hasOwn(factorySMTP, key) || value === "" || value === null);
  if (factoryMail) realm.smtpServer = {};
  realm.attributes = { ...realm.attributes, frontendUrl: appURL };
  // The invitation e-mail is worded by the Milvago e-mail theme.
  realm.emailTheme = "milvago";
  const realmUpdate = await identityRequest(base + "/admin/realms/milvago", {
    method: "PUT",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify(realm),
  });
  if (!realmUpdate.ok) throw new Error("Keycloak realm URL update returned HTTP " + realmUpdate.status);
  const configuredRealm = await call("");
  if (factoryMail && Object.keys(configuredRealm.smtpServer || {}).length !== 0) {
    throw new Error("The development SMTP configuration was not removed");
  }
  if (!configuredRealm.smtpServer?.host) {
    console.log("SMTP is not configured. Configure and test a real SMTP server in Milvago before sending invitations or password-reset e-mails.");
  }
  const resetPath = base + "/admin/realms/milvago/authentication/flows/" +
    encodeURIComponent(realm.resetCredentialsFlow || "reset credentials") + "/executions";
  const readReset = async () => {
    const response = await identityRequest(resetPath, { headers });
    if (!response.ok) throw new Error("Keycloak password reset flow lookup returned HTTP " + response.status);
    return response.json();
  };
  const otpReset = (await readReset()).find((entry) => entry.displayName === "Reset - Conditional OTP");
  if (!otpReset?.id) throw new Error("Keycloak password reset OTP step is missing");
  if (otpReset.requirement !== "DISABLED") {
    const change = await identityRequest(resetPath, {
      method: "PUT",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({ id: otpReset.id, requirement: "DISABLED" }),
    });
    if (!change.ok) throw new Error("Keycloak password reset OTP change returned HTTP " + change.status);
  }
  const applied = (await readReset()).find((entry) => entry.id === otpReset.id);
  if (applied?.requirement !== "DISABLED") throw new Error("Keycloak password reset OTP change was not applied");
})().catch((error) => {
  console.error("Error: " + error.message);
  process.exitCode = 1;
});
' || fail 'Keycloak could not be configured for the LAN address and password-only recovery.'
run_docker "${compose[@]}" up --no-deps --force-recreate --no-build --exit-code-from migrate migrate || fail 'The resumable storage migration or instance bootstrap failed; the API remains stopped.'
prepare_postgres_operations || fail 'PostgreSQL operations preparation failed; the API remains stopped.'
run_docker "${compose[@]}" up -d --no-build --no-deps database identity application gateway maintenance projector partitions
# Caddy reads the mounted Caddyfile at startup, so a rerun must reload it.
run_docker "${compose[@]}" restart gateway || fail 'The Caddy gateway could not reload its configuration.'
gateway_id=$(run_docker "${compose[@]}" ps -q gateway)
if [[ -z "$gateway_id" ]]; then
  run_docker "${compose[@]}" logs --tail 40 gateway >&2 || true
  fail 'The Caddy gateway did not start.'
fi
printf 'Waiting for Community readiness; storage migration may take up to 30 minutes...\n'
if ! run_docker run --rm --network host -e "MILVAGO_APP_URL=http://$host_ip:4020" "$NODE_IMAGE" node -e '
(async () => {
  const deadline = performance.now() + 31 * 60 * 1000;
  while (performance.now() < deadline) {
    try {
      const response = await fetch(process.env.MILVAGO_APP_URL + "/readyz", {
        signal: AbortSignal.timeout(2000),
      });
      if (response.status === 200) return;
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("Community did not become ready at the LAN address");
})().catch((error) => {
  console.error("Error: " + error.message);
  process.exitCode = 1;
});
' ; then
  run_docker "${compose[@]}" ps >&2 || true
  run_docker "${compose[@]}" logs --tail 40 gateway >&2 || true
  fail 'The Community gateway did not become ready. Check the application container logs.'
fi
printf '\nOpen %s for initial setup.\n' "$public_origin"
printf 'Find the setup token and generated secrets in %s/.env (owner-only).\n' "$root"
if [[ "$host_ip" == 127.0.0.1 ]]; then
  printf 'Local access only: open the URL on this server, or use an SSH tunnel from your computer.\n'
  printf 'SSH tunnel example: ssh -L 4020:127.0.0.1:4020 user@server\n'
else
  printf 'If the page is unreachable, allow TCP port 4020 through the host firewall.\n'
fi

}

main "$@"
