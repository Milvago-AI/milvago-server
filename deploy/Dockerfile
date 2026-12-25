FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS dlp
WORKDIR /build/dlp-engine
RUN rustup target add wasm32-unknown-unknown
COPY dlp-engine/ ./
RUN cargo test --locked && cargo build --release --locked --target wasm32-unknown-unknown

FROM dlp AS discovery
WORKDIR /build/discovery-engine
COPY discovery-engine/ ./
RUN cargo test --locked && cargo build --release --locked --target wasm32-unknown-unknown

FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS ui
WORKDIR /build/console
RUN node -e 'if (process.versions.node !== "26.15.0") process.exit(1)'
COPY console/package*.json ./
RUN npm ci --ignore-scripts
COPY console/ ./
COPY --from=dlp /build/dlp-engine/target/wasm32-unknown-unknown/release/milvago_dlp_engine.wasm public/dlp_engine.wasm
COPY --from=discovery /build/discovery-engine/target/wasm32-unknown-unknown/release/milvago_discovery_engine.wasm public/discovery_engine.wasm
COPY deploy/theme/milvago/login/resources/js/milvago.js /build/deploy/theme/milvago/login/resources/js/milvago.js
RUN npm test && npm run build
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS api
WORKDIR /build/server
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=dlp /build/dlp-engine/target/wasm32-unknown-unknown/release/milvago_dlp_engine.wasm internal/app/dlp_engine.wasm
COPY --from=discovery /build/discovery-engine/target/wasm32-unknown-unknown/release/milvago_discovery_engine.wasm internal/app/discovery_engine.wasm
RUN go test ./... && CGO_ENABLED=0 go build -trimpath -o /milvago ./cmd/milvago
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
USER 65532:65532
COPY --from=api /milvago /milvago
COPY licenses/ /licenses/
COPY --from=discovery /build/discovery-engine/LICENSE /licenses/discovery-engine-LICENSE
COPY --from=discovery /build/discovery-engine/NOTICE /licenses/discovery-engine-NOTICE
COPY --from=ui /build/console/dist /console
ENV STATIC_DIR=/console
EXPOSE 4020
ENTRYPOINT ["/milvago"]
