export GOWORK := off
GO_VERSION := $(shell awk '$$1 == "go" {print $$2}' go.mod)
export GOTOOLCHAIN ?= go$(GO_VERSION)

VERSION ?= dev
COMMIT  ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)
FUZZTIME ?= 10s
GOLANGCI_LINT_VERSION := v2.16.0
STATICCHECK_VERSION   := v0.8.2
GOVULNCHECK_VERSION   := v1.11.0
GREMLINS_VERSION      := v0.9.2

.PHONY: build check clean toolchain modules fmt-check vet lint staticcheck govulncheck test fuzz mutate container-check integration integration-check

build: toolchain
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/alisa-ha-adapter ./cmd/alisa-ha-adapter

# Add lint to check once baseline golangci-lint findings are cleared in follow-up PRs.
check: toolchain modules fmt-check vet staticcheck govulncheck test build

clean:
	rm -rf bin coverage.out alisa-ha-adapter

toolchain:
	@expected=go$$(awk '$$1 == "go" {print $$2}' go.mod); \
	actual=$$(go env GOVERSION) || exit 1; \
	if [ "$$actual" != "$$expected" ]; then \
		echo "Expected $$expected, got $$actual" >&2; exit 1; \
	fi; \
	echo "Using $$actual"

modules:
	go mod tidy -diff
	go mod verify

fmt-check:
	@root=$$(go env GOROOT) || exit 1; \
	files=$$("$$root/bin/gofmt" -l .) || exit 1; \
	if [ -n "$$files" ]; then \
		printf 'Run gofmt on these files:\n%s\n' "$$files" >&2; exit 1; \
	fi

vet:
	go vet ./...

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

staticcheck:
	go run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...

govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

test:
	go test -race -coverprofile=coverage.out ./...
	sh scripts/check-coverage.sh coverage.out

fuzz: toolchain
	FUZZTIME=$(FUZZTIME) sh scripts/run-fuzz.sh

mutate: toolchain
	go run github.com/go-gremlins/gremlins/cmd/gremlins@$(GREMLINS_VERSION) unleash --test-selection --output-statuses=l $(MUTATE_FLAGS) ./internal/device/... ./internal/config ./internal/yandex

container-check:
	sh scripts/check-container.sh

integration: toolchain
	go test -count=1 -timeout=15m -v -run '^TestIntegration$$' ./tests/integration -args -docker

integration-check: toolchain
	go test -count=1 -timeout=15m -v -skip '^TestIntegration$$' ./tests/integration -args -docker
