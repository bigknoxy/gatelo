# syntax=docker/dockerfile:1.7
# Build context: repository root.

FROM node:24-alpine AS web
WORKDIR /src/web
# pnpm version comes from "packageManager" in web/package.json (corepack).
RUN corepack enable
COPY web/ ./
RUN pnpm install --frozen-lockfile && pnpm build

FROM golang:1.26.2-alpine AS build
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

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gatelo-server /out/gatelo /usr/local/bin/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gatelo-server"]
