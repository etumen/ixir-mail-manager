GO ?= go
TAILWIND ?= tailwindcss
VERSION := v0.10.0

.PHONY: assets test release

assets:
	$(TAILWIND) --input web/input.css --output web/static/app.css --minify

test:
	CGO_ENABLED=0 $(GO) test ./...
	$(GO) vet ./...

release:
	mkdir -p dist
	CGO_ENABLED=0 sh deploy/license-notices.sh "$(GO)" > dist/DEPENDENCY-LICENSES.txt
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/ixir-mail-manager-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/ixir-mail-manager-linux-arm64 .
	tar -czf dist/ixir-mail-manager-$(VERSION)-linux-amd64.tar.gz -C dist ixir-mail-manager-linux-amd64 DEPENDENCY-LICENSES.txt -C .. LICENSE THIRD_PARTY.md web/static/htmx.LICENSE web/static/tailwind.LICENSE
	tar -czf dist/ixir-mail-manager-$(VERSION)-linux-arm64.tar.gz -C dist ixir-mail-manager-linux-arm64 DEPENDENCY-LICENSES.txt -C .. LICENSE THIRD_PARTY.md web/static/htmx.LICENSE web/static/tailwind.LICENSE
	cd dist && sha256sum ixir-mail-manager-$(VERSION)-linux-*.tar.gz > SHA256SUMS
