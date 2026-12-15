export GOWORK := off

.PHONY: build check toolchain modules fmt-check vet staticcheck govulncheck test container-check

build: toolchain
	go build ./cmd/alisa-ha-adapter

check: toolchain modules fmt-check vet staticcheck govulncheck test build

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

staticcheck:
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

test:
	go test -race -coverprofile=coverage.out ./...
	sh scripts/check-coverage.sh coverage.out

container-check:
	sh scripts/check-container.sh

.PHONY: integration integration-check
integration: toolchain
	go test -count=1 -timeout=15m -v -run '^TestIntegration$$' ./tests/integration -args -docker

integration-check: toolchain
	go test -count=1 -timeout=15m -v -skip '^TestIntegration$$' ./tests/integration -args -docker
