FROM rust:1.100.0-trixie@sha256:223cc32ddca8f3ee90c436dbc94b6b5f052ea7f9653c5201e9612f08ad7d21b8 AS dlp
WORKDIR /build/dlp-engine
RUN rustup target add wasm32-unknown-unknown
COPY dlp-engine/ ./
RUN cargo test --locked && cargo build --release --locked --target wasm32-unknown-unknown

FROM dlp AS discovery
WORKDIR /build/discovery-engine
COPY discovery-engine/ ./
RUN cargo test --locked && cargo build --release --locked --target wasm32-unknown-unknown

FROM node:26.14.0-trixie-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS ui
WORKDIR /build/console
RUN node -e 'if (process.versions.node !== "26.13.0") process.exit(1)'
COPY console/package*.json ./
RUN npm ci --ignore-scripts
COPY console/ ./
COPY --from=dlp /build/dlp-engine/target/wasm32-unknown-unknown/release/milvago_dlp_engine.wasm public/dlp_engine.wasm
COPY --from=discovery /build/discovery-engine/target/wasm32-unknown-unknown/release/milvago_discovery_engine.wasm public/discovery_engine.wasm
COPY deploy/theme/milvago/login/resources/js/milvago.js /build/deploy/theme/milvago/login/resources/js/milvago.js
RUN npm test && npm run build
FROM golang:1.27.4-trixie@sha256:b54b2639de8c1bfe538ec5ffc45f29b1932235ac5f6d63c059853646677112d9 AS api
WORKDIR /build/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=dlp /build/dlp-engine/target/wasm32-unknown-unknown/release/milvago_dlp_engine.wasm internal/app/dlp_engine.wasm
COPY --from=discovery /build/discovery-engine/target/wasm32-unknown-unknown/release/milvago_discovery_engine.wasm internal/app/discovery_engine.wasm
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -o /milvago ./cmd/milvago
FROM gcr.io/distroless/static-debian13:nonroot@sha256:25ac8f0c3b2334a9eb05452266bd4697864a8c8ef0ef71e5e6480d7f92868329
USER 65532:65532
COPY --from=api /milvago /milvago
COPY licenses/ /licenses/
COPY --from=discovery /build/discovery-engine/LICENSE /licenses/discovery-engine-LICENSE
COPY --from=discovery /build/discovery-engine/NOTICE /licenses/discovery-engine-NOTICE
COPY --from=ui /build/console/dist /console
ENV STATIC_DIR=/console
EXPOSE 4020
ENTRYPOINT ["/milvago"]
