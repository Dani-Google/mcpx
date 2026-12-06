# Local versions of the checks CI runs. `make check` before you push.
GOLANGCI_LINT_VERSION ?= v2.15
GOVULNCHECK_VERSION   ?= v1.10.0
GITLEAKS_VERSION      ?= v8.30.1

.PHONY: build test vet lint vuln secrets fuzz check

build:
	go build ./...

test:
	go test -race ./...

vet:
	go vet ./...

# Includes gosec; the ruleset is in .golangci.yml.
lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

secrets:
	go run github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION) git --no-banner --redact .

# 30 seconds per target, like CI. Raise FUZZTIME for a longer run.
FUZZTIME ?= 30s
fuzz:
	go test ./internal/mcp -run '^$$' -fuzz '^FuzzParseRequest$$' -fuzztime $(FUZZTIME)
	go test ./internal/mcp -run '^$$' -fuzz '^FuzzParseToolsListResult$$' -fuzztime $(FUZZTIME)

	go test ./internal/config -run '^$$' -fuzz '^FuzzLoad$$' -fuzztime $(FUZZTIME)

check: build vet test lint vuln
