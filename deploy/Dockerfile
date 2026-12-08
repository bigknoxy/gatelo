# syntax=docker/dockerfile:1.7
# Build context: repository root.

FROM node:25-alpine@sha256:bdf2cca6fe3dabd014ea60163eca3f0f7015fbd5c7ee1b0e9ccb4ced6eb02ef4 AS web
WORKDIR /src/web
# pnpm version comes from "packageManager" in web/package.json (corepack).
# Node 25+ no longer bundles corepack, so install a pinned copy.
RUN rm -f /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && npm install -g corepack@0.37.0 && corepack enable
COPY web/ ./
RUN pnpm install --frozen-lockfile && pnpm build

FROM golang:1.27.0-alpine@sha256:4c9fe60190a2a3350ddc51de80d0224b8a6698d12bdfc999fee45ea9d6c46dbc AS build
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
