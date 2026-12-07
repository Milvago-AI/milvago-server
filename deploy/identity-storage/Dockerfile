FROM gcr.io/distroless/static-debian13:nonroot@sha256:18f4cc26c9ffa7f20a359298be7deadac5c607c8e03a02b8119f1a5fc2f82c99 AS runtime-base

FROM node:26.13.0-trixie-slim@sha256:e4db4c914bf8ad241bd24804fc25d272d89bad97e68cdc8a1414862790a02c39 AS node-runtime
WORKDIR /build/identity
COPY --chmod=0555 scripts/identity-storage-state.mjs scripts/identity-storage-state.test.mjs scripts/identity-storage-controller.mjs scripts/identity-storage-controller.test.mjs ./
USER 65532:65532
RUN --network=none timeout 30 node --test identity-storage-state.test.mjs identity-storage-controller.test.mjs
RUN --network=none set -eu; \
    dpkg-query -W -f='${binary:Package}\t${Version}\n' libatomic1 > /tmp/node-libatomic-package.tsv; \
    install -m 0644 /usr/share/doc/libatomic1/copyright /tmp/node-libatomic-LICENSE; \
    sha256sum /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0 > /tmp/node-libatomic.sha256

FROM postgres:18.6@sha256:bd5dfa494a5a259704365813dbfa5fa6b3e69be7348d43b547f540c730478583 AS native
USER 0:0
# These PGDG artifacts were checked against their signed repository index.
ADD --checksum=sha256:bfd1d4e64e1a87c637a84e8a712a517ae8059ec969ba57fe402b259ede61e2b8 https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-18/libpq5_18.7-1.pgdg13+2_amd64.deb /tmp/packages/libpq5.deb
ADD --checksum=sha256:b0d721b5c5350974cebf5065928e9c498cb8ec1d370f27fc1a03f743b73a505c https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-18/postgresql-18_18.7-1.pgdg13+2_amd64.deb /tmp/packages/postgresql.deb
ADD --checksum=sha256:3a10dfab02c13a68a3da8271e805fb3a856d843a70060dfbc5f4c3c554efd2d7 https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-18/postgresql-18-jit_18.7-1.pgdg13+2_amd64.deb /tmp/packages/jit.deb
ADD --checksum=sha256:4855bbf19a33c49468ccc41b7ef975192204b7da73dc78d409578eba67eefdbe https://apt.postgresql.org/pub/repos/apt/pool/main/p/postgresql-18/postgresql-client-18_18.7-1.pgdg13+2_amd64.deb /tmp/packages/client.deb
RUN --network=none set -eu; \
    test "$(dpkg --print-architecture)" = amd64; \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 0555 /usr/sbin/policy-rc.d; \
    printf 'create_main_cluster = false\n' > /etc/postgresql-common/createcluster.conf; \
    DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/packages/*.deb; \
    test -z "$(dpkg --audit)"; rm -rf /tmp/packages
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/LICENSE /usr/local/share/milvago/node-LICENSE
COPY --from=node-runtime /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0 /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0
COPY --from=node-runtime /usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0 /usr/lib/x86_64-linux-gnu/libatomic.so.1
COPY --from=node-runtime /tmp/node-libatomic-package.tsv /tmp/node-libatomic-LICENSE /tmp/node-libatomic.sha256 /usr/local/share/milvago/
COPY --chmod=0555 deploy/identity-storage/collect-runtime.sh /collect-runtime.sh
USER 999:999
RUN --network=none timeout 30 sh /collect-runtime.sh

FROM golang:1.27.4-trixie@sha256:b54b2639de8c1bfe538ec5ffc45f29b1932235ac5f6d63c059853646677112d9 AS helper
WORKDIR /build/server
ENV GOMAXPROCS=2 GOMEMLIMIT=768MiB GOCACHE=/tmp/go-cache GOTOOLCHAIN=local
COPY server/go.mod server/go.sum ./
# Only module metadata is present in this dependency-fetch step. Product source
# is copied afterwards and every build/test execution below is offline.
RUN --network=default timeout 180 env GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOPRIVATE= GONOPROXY= GONOSUMDB= go mod download
COPY --chmod=0555 server/internal/identitystorage/ ./internal/identitystorage/
COPY --chmod=0555 server/cmd/milvago-identity-storage/ ./cmd/milvago-identity-storage/
USER 65532:65532
RUN --network=none timeout 180 sh -ec 'export GOPROXY=off GOSUMDB=off GOFLAGS="-mod=readonly -p=2"; \
    go vet ./internal/identitystorage ./cmd/milvago-identity-storage; \
    go test -race -count=1 -timeout=90s ./internal/identitystorage ./cmd/milvago-identity-storage; \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /tmp/milvago-identity-storage ./cmd/milvago-identity-storage; \
    go version -m /tmp/milvago-identity-storage > /tmp/identity-helper-buildinfo.txt; \
    mkdir -p /tmp/identity-licenses; \
    install -m 0644 /usr/local/go/LICENSE /tmp/identity-licenses/Go-LICENSE; \
    go list -deps -f "{{with .Module}}{{.Dir}}{{end}}" ./cmd/milvago-identity-storage | sort -u > /tmp/identity-modules; \
    while IFS= read -r directory; do \
      case "$directory" in /go/pkg/mod/*) ;; ""|/build/server) continue ;; *) exit 1 ;; esac; \
      test -f "$directory/LICENSE"; \
      install -D -m 0644 "$directory/LICENSE" "/tmp/identity-licenses/go/${directory#/go/pkg/mod/}/LICENSE"; \
    done < /tmp/identity-modules'

FROM runtime-base
LABEL org.opencontainers.image.title="Milvago identity database migration runtime" \
      io.milvago.identity.postgresql-version="18.7-1.pgdg13+2"
COPY --from=native /tmp/identity-runtime/ /
COPY --from=helper --chmod=0555 /tmp/milvago-identity-storage /milvago-identity-storage
COPY --from=helper /tmp/identity-helper-buildinfo.txt /usr/share/milvago/identity-helper-buildinfo.txt
COPY --from=helper /tmp/identity-licenses/ /licenses/
COPY --from=node-runtime --chmod=0555 /build/identity/identity-storage-state.mjs /build/identity/identity-storage-controller.mjs /usr/local/lib/milvago/
# COPY of an empty directory does not establish its destination mode. Create
# these two fixed paths explicitly, without adding a shell to the runtime.
USER 0:0
RUN --network=none ["/usr/local/bin/node", "--input-type=module", "-e", "import {mkdirSync,lstatSync,chmodSync,chownSync} from 'node:fs'; for (const path of ['/scratch','/state']) { mkdirSync(path,{recursive:true,mode:0o700}); const entry=lstatSync(path); if (!entry.isDirectory() || entry.isSymbolicLink()) throw Error('Invalid private directory'); chmodSync(path,0o700); chownSync(path,65532,65532); }"]
ENV HOME=/nonexistent TMPDIR=/scratch
USER 65532:65532
RUN --network=none ["/usr/local/libexec/milvago-identity/pg_dump", "--version"]
RUN --network=none ["/usr/local/libexec/milvago-identity/psql", "--version"]
ENTRYPOINT ["/usr/local/bin/node", "/usr/local/lib/milvago/identity-storage-controller.mjs"]
CMD ["check"]
