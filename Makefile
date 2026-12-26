.PHONY: build ui test dev legal-check third-party snapshot

# Go binary with the UI embedded. internal/web/dist is checked in, so this works without Node.
build:
	go build -o bin/monitor ./cmd/monitor

# Rebuild the UI (Svelte + Vite) into internal/web/dist, then the binary.
ui:
	cd web && npm ci && npm run build
	$(MAKE) build

test:
	go vet ./...
	go test -race ./...

# UI with hot reload at http://localhost:5173; needs `monitor serve` running for the API.
dev:
	cd web && npm run dev

# Release archives for every platform in dist/, without publishing anything
# (needs goreleaser). Real releases: push a tag vX.Y.Z (see .goreleaser.yaml).
snapshot:
	goreleaser release --snapshot --clean

# Licenses of the dependencies in the binary and the UI; rerun after changing them.
third-party:
	./scripts/third-party.sh

# Must pass before the repository goes public: no placeholder left in the
# legal files, and a license header in every source file.
legal-check:
	@status=0; \
	if grep -n '\[PROJECT_NAME\]\|\[YOUR_EMAIL\]\|\[DOMAIN\]\|\[YOUR_FULL_NAME\]' NOTICE CLA.md CONTRIBUTING.md; then \
		echo "legal-check: replace the placeholders above"; status=1; fi; \
	missing=$$(find . \( -path ./web/node_modules -o -path ./bin -o -path ./internal/web/dist -o -path ./.git \) -prune -o \
		-type f \( -name '*.go' -o -name '*.js' -o -name '*.svelte' -o -name '*.css' -o -name '*.html' -o -name '*.yaml' -o -name '*.sh' \) -print \
		| xargs grep -L 'SPDX-License-Identifier: AGPL-3.0-only'); \
	if [ -n "$$missing" ]; then echo "legal-check: no license header in:"; echo "$$missing"; status=1; fi; \
	[ $$status = 0 ] && echo "legal-check: ok"; exit $$status
