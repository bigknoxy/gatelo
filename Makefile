VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
  -X gatelo/internal/version.Version=$(VERSION) \
  -X gatelo/internal/version.Commit=$(COMMIT) \
  -X gatelo/internal/version.Date=$(DATE)

.PHONY: build test lint web docker
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/gatelo ./cmd/gatelo
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/gatelo-server ./cmd/gatelo-server

# Integration tests run when GATELO_TEST_DATABASE_URL is set.
test:
	go test -race -count=1 ./...

lint:
	go vet ./...
	@test -z "$$(gofmt -l cmd internal web/embed.go engineslock.go)" || (gofmt -l cmd internal web/embed.go engineslock.go; echo "gofmt needed"; exit 1)

web:
	cd web && pnpm install --frozen-lockfile && pnpm build

docker:
	docker build -f deploy/Dockerfile --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t gatelo/gatelo-server:$(VERSION) .
