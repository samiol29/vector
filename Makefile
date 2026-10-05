# Vector build, test and release commands (docs/vector-spec.md §23).
SHELL := /bin/bash
GO ?= go
MODULE := github.com/samiol29/vector
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X $(MODULE)/internal/version.Version=$(VERSION)
GOBIN := $(shell $(GO) env GOPATH)/bin
ALLOWED_LICENSES := MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC
VECTORKIT := ios/Packages/VectorKit
IOS_DEVICE ?=

.PHONY: help build dev test test-go test-swift test-ios e2e fuzz lint lint-go lint-swift fmt licenses vuln contracts contracts-check release ios-dev ios-testflight clean

help:
	@grep -E '^[a-z-]+:' Makefile | grep -v PHONY | cut -d: -f1 | tr '\n' ' '; echo

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o dist/vector ./cmd/vector

dev: ## daemon with VECTOR_DEV_INSECURE_LOCAL=1 for the iOS Simulator
	VECTOR_DEV_INSECURE_LOCAL=1 $(GO) run ./cmd/vector daemon

test: contracts-check test-go test-swift ## go test ./... + swift test (VectorKit); app tests join in phase 14

test-go:
	$(GO) test -race -count=1 ./...

test-swift:
	cd $(VECTORKIT) && swift test

test-ios: ## xcodebuild test for the app target (added with the app in phase 14)
	@test -d ios/Vector.xcodeproj || { echo "ios/Vector.xcodeproj does not exist yet (phase 14)"; exit 1; }
	xcodebuild test -project ios/Vector.xcodeproj -scheme Vector -destination 'platform=iOS Simulator,name=iPhone 17'

e2e: ## daemon + fakeclaude + fakeapns + iOS Simulator UI tests (phase 16)
	@test -d test/e2e || { echo "test/e2e does not exist yet (phase 16)"; exit 1; }
	$(GO) test -tags e2e -count=1 ./test/e2e/...

fuzz: ## shim, adapter and statement-parser fuzzers, 60 s each
	@for spec in $$($(GO) list ./... | while read p; do d=$${p#$(MODULE)/}; grep -l '^func Fuzz' $$d/*_test.go 2>/dev/null | while read f; do grep -ho '^func Fuzz[A-Za-z0-9_]*' $$f | sed "s|func ||; s|^|$$p |"; done; done); do :; done; \
	$(GO) list ./... | while read p; do d=$${p#$(MODULE)/}; for f in $$(grep -ho '^func Fuzz[A-Za-z0-9_]*' $$d/*_test.go 2>/dev/null | sed 's/func //'); do echo "== fuzz $$p $$f"; $(GO) test $$p -run '^$$' -fuzz "^$$f$$" -fuzztime 60s || exit 1; done; done

lint: lint-go lint-swift

lint-go:
	golangci-lint run ./...

lint-swift:
	cd ios && swiftformat --lint . && swiftlint lint --strict

fmt:
	gofmt -w $$(git ls-files '*.go' | grep -v '_gen.go')
	cd ios && swiftformat .

licenses: ## fail on any dependency whose licence is not on the allowlist (hand-reviewed pins: deploy/licenses/pinned.json)
	@ignore=$$($(GO) run ./tools/licensepin) || exit 1; \
	$(GOBIN)/go-licenses check ./... --allowed_licenses=$(ALLOWED_LICENSES) $${ignore:+--ignore $$ignore}

vuln:
	$(GOBIN)/govulncheck ./...

contracts: ## regenerate Go + Swift contract types and examples from schema/vector.schema.json
	$(GO) run ./tools/contractgen

contracts-check:
	$(GO) run ./tools/contractgen -check

release: ## universal vector binary, -tags release
	mkdir -p dist
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build -tags release -trimpath -ldflags "$(LDFLAGS)" -o dist/vector-arm64 ./cmd/vector
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 $(GO) build -tags release -trimpath -ldflags "$(LDFLAGS)" -o dist/vector-amd64 ./cmd/vector
	lipo -create -output dist/vector dist/vector-arm64 dist/vector-amd64
	rm dist/vector-arm64 dist/vector-amd64
	@file dist/vector

ios-dev: ## build, sign (free Personal Team) and install on the connected iPhone; repeat every <= 7 days
	@test -d ios/Vector.xcodeproj || { echo "ios/Vector.xcodeproj does not exist yet (phase 14)"; exit 1; }
	./ios/scripts/install-device.sh $(IOS_DEVICE)

ios-testflight: ## paid enrolment only
	@echo "TestFlight requires the paid Apple Developer Program; the free Personal Team build is 'make ios-dev'."; exit 1

clean:
	rm -rf dist coverage.out $(VECTORKIT)/.build
