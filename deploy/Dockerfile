# syntax=docker/dockerfile:1.7
# Build context: repository root.

FROM node:26-alpine@sha256:454d0b047f8c94058fee4e5c4c05c6ff84eb61989321c334cbb6f343f295a9eb AS web
WORKDIR /src/web
# pnpm version comes from "packageManager" in web/package.json (corepack).
# Node 25+ no longer bundles corepack, so install a pinned copy.
RUN npm install -g corepack@0.37.0 && corepack enable
COPY web/ ./
RUN pnpm install --frozen-lockfile && pnpm build

FROM golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
ENV CGO_ENABLED=0
RUN LDFLAGS="-s -w -X gatelo/internal/version.Version=${VERSION} -X gatelo/internal/version.Commit=${COMMIT} -X gatelo/internal/version.Date=${DATE}" \
 && go build -trimpath -ldflags "$LDFLAGS" -o /out/gatelo-server ./cmd/gatelo-server \
 && go build -trimpath -ldflags "$LDFLAGS" -o /out/gatelo ./cmd/gatelo

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/gatelo-server /out/gatelo /usr/local/bin/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gatelo-server"]
