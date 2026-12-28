FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS runtime-base

FROM postgres:19.0-trixie@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8 AS native
USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gcc meson ninja-build pkg-config \
      libpq-dev=19.0-2.pgdg13+1 libssl-dev=3.5.10-1~deb13u1 \
      libxml2-dev=2.12.7+dfsg+really2.9.14-2.1+deb13u3 \
      liblz4-dev=1.10.0-4 libzstd-dev=1.5.7+dfsg-1+deb13u1 \
      libbz2-dev=1.0.8-6 zlib1g-dev=1:1.3.dfsg+really1.3.1-1+deb13u1
RUN curl --fail --show-error --silent --location --max-redirs 3 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 120 --max-filesize 16777216 \
      --output /tmp/pgbackrest.tar.gz \
      https://github.com/pgbackrest/pgbackrest/releases/download/release/2.60.0/pgbackrest-2.60.0.tar.gz \
    && echo '6d3ee1b5defdadc85228969b4be804096f5e65e54707bb95c7c4c4ce41f5d007  /tmp/pgbackrest.tar.gz' | sha256sum -c - \
    && mkdir /src \
    && tar -xzf /tmp/pgbackrest.tar.gz -C /src --no-same-owner \
    && install -d -o postgres -g postgres /build
COPY deploy/pgbackrest/archive-lookahead.sh /archive-lookahead.sh
RUN --network=none sh /archive-lookahead.sh
USER postgres
RUN --network=none timeout 180 sh -ec 'meson setup /build /src/pgbackrest-2.60.0 --buildtype=release -Dlibssh2=disabled -Dlibsystemd=disabled -Dlibzstd=enabled && ninja -C /build -j 2 && meson test -C /build --suite smoke --num-processes 1 --timeout-multiplier 2 && install -D -m 0555 /build/src/pgbackrest /build/out/pgbackrest'
USER root
COPY --from=runtime-base /etc/passwd /tmp/runtime-passwd
COPY --from=runtime-base /etc/group /tmp/runtime-group
COPY deploy/pgbackrest/collect-runtime.sh /collect-runtime.sh
RUN --network=none sh /collect-runtime.sh

FROM postgres:19.0-trixie@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8 AS postgres-headers
USER root
WORKDIR /packages
RUN timeout 120 apt-get update \
 && timeout 120 apt-get download postgresql-server-dev-19=19.0-2.pgdg13+1 libpq-dev=19.0-2.pgdg13+1 \
 && for package in /packages/*.deb; do dpkg-deb --extract "$package" /headers; done \
 && sha256sum /packages/*.deb

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS postgres-support
COPY --from=postgres-headers /headers/usr/include/ /usr/include/
COPY --from=postgres-headers /usr/lib/postgresql/19/lib/pgxs/ /usr/lib/postgresql/19/lib/pgxs/
COPY --from=postgres-headers /usr/lib/postgresql/19/bin/pg_config /usr/lib/postgresql/19/bin/pg_config
COPY --chmod=0555 deploy/postgres-support/ /source/
RUN install -d -o 65532 -g 65532 /build && install -d -o 999 -g 999 /tmp/postgres-empty
WORKDIR /build
USER 65532:65532
RUN --network=none timeout 30 make -f /source/Makefile srcdir=/source VPATH=/source PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config with_llvm=no \
 && timeout 10 make -f /source/Makefile srcdir=/source VPATH=/source PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config with_llvm=no DESTDIR=/tmp/postgres-install install \
 && install -d /tmp/postgres-bundle \
 && install -m 0444 /tmp/postgres-install/usr/lib/postgresql/19/lib/milvago_lockcheck.so /tmp/postgres-bundle/ \
 && install -m 0444 /tmp/postgres-install/usr/share/postgresql/19/extension/milvago_lockcheck.control /tmp/postgres-install/usr/share/postgresql/19/extension/milvago_lockcheck--1.0.sql /tmp/postgres-bundle/

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS helper
WORKDIR /build/server
ENV GOMAXPROCS=2 GOMEMLIMIT=768MiB GOCACHE=/tmp/go-cache GOTOOLCHAIN=local
COPY server/go.mod server/go.sum ./
RUN go mod download golang.org/x/sys
COPY --chmod=0555 server/internal/backup/ ./internal/backup/
COPY --chmod=0555 server/cmd/milvago-backup/ ./cmd/milvago-backup/
COPY --from=native /build/out/pgbackrest /native/pgbackrest
COPY --from=postgres-support /tmp/postgres-bundle/ /native/postgres-support/
USER 65532:65532
# Resolve the exact dependency selected by go.mod, even after a version bump.
RUN --network=none set -eu; \
    directory="$(GOPROXY=off go list -mod=readonly -m -f '{{.Dir}}' golang.org/x/sys)"; \
    case "$directory" in /go/pkg/mod/golang.org/x/sys@v*) ;; *) exit 1 ;; esac; \
    test -s "$directory/LICENSE"; test ! -L "$directory/LICENSE"; \
    install -m 0644 "$directory/LICENSE" /tmp/golang-x-sys-LICENSE
ARG MILVAGO_BUILD_TAGS=""
RUN --network=none timeout 180 sh -ec 'export GOPROXY=off GOSUMDB=off GOFLAGS="-mod=readonly -p=2"; go vet -tags "$MILVAGO_BUILD_TAGS" ./internal/backup ./cmd/milvago-backup; go test -race -tags "$MILVAGO_BUILD_TAGS" -count=1 -timeout=90s ./internal/backup ./cmd/milvago-backup; native_digest="$(sha256sum /native/pgbackrest | cut -d " " -f 1)"; postgres_digest="$(cd /native/postgres-support && sha256sum milvago_lockcheck.so milvago_lockcheck.control milvago_lockcheck--1.0.sql | sha256sum | cut -d " " -f 1)"; CGO_ENABLED=0 go build -tags "$MILVAGO_BUILD_TAGS" -trimpath -ldflags "-s -w -X milvago/server/internal/backup.NativeDigest=$native_digest -X milvago/server/internal/backup.PostgresSupportDigest=$postgres_digest" -o /tmp/milvago-backup ./cmd/milvago-backup; go version -m /tmp/milvago-backup > /tmp/helper-buildinfo.txt'

FROM runtime-base
LABEL org.opencontainers.image.title="Milvago PostgreSQL backup runtime" \
      org.opencontainers.image.version="pgbackrest-2.60.0-milvago.1" \
      org.opencontainers.image.source="https://github.com/pgbackrest/pgbackrest/releases/tag/release/2.60.0"
COPY --from=native /runtime/ /
COPY --from=helper --chmod=0555 /tmp/milvago-backup /milvago-backup
COPY --from=postgres-support --chown=0:0 --chmod=0755 /tmp/postgres-empty/ /usr/share/milvago/postgres-support/19/
COPY --from=postgres-support --chmod=0444 /tmp/postgres-bundle/milvago_lockcheck.so /tmp/postgres-bundle/milvago_lockcheck.control /tmp/postgres-bundle/milvago_lockcheck--1.0.sql /usr/share/milvago/postgres-support/19/
COPY --from=postgres-support --chown=999:999 /tmp/postgres-empty/ /var/lib/milvago/postgres-support/extension/
COPY --from=helper /tmp/helper-buildinfo.txt /usr/share/milvago/backup-helper-buildinfo.txt
COPY --from=helper /usr/local/go/LICENSE /licenses/Go-LICENSE
COPY --from=helper /tmp/golang-x-sys-LICENSE /licenses/golang-x-sys-LICENSE
USER 65532:65532
RUN ["/usr/local/bin/pgbackrest", "version"]
RUN ["/milvago-backup", "binary-digest"]
RUN ["/milvago-backup", "postgres-support-digest"]
ENTRYPOINT ["/milvago-backup"]
CMD ["hold"]
