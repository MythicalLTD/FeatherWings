GIT_HEAD = $(shell git rev-parse HEAD | head -c8)

build:
	GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -gcflags "all=-trimpath=$(CURDIR)" -o build/wings_linux_amd64 -v wings.go
	GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -gcflags "all=-trimpath=$(CURDIR)" -o build/wings_linux_arm64 -v wings.go

test:
	go test -race ./...

swagger:
	@command -v swag >/dev/null 2>&1 || { echo >&2 "swag command not found. Please install swag (https://github.com/swaggo/swag) to generate Swagger docs."; exit 1; }
	go generate ./router

debug-swagger:
	go generate ./router
	go build -ldflags="-X github.com/mythicalltd/featherwings/system.Version=$(GIT_HEAD)"
	sudo ./featherwings --debug --ignore-certificate-errors --config config.yml --pprof --pprof-block-rate 1

debug:
	go build -ldflags="-X github.com/mythicalltd/featherwings/system.Version=$(GIT_HEAD)"
	sudo ./featherwings --debug --ignore-certificate-errors --config config.yml --pprof --pprof-block-rate 1

# Runs a remotly debuggable session for Wings allowing an IDE to connect and target
# different breakpoints.
rmdebug:
	go build -gcflags "all=-N -l" -ldflags="-X github.com/mythicalltd/featherwings/system.Version=$(GIT_HEAD)" -race
	sudo dlv --listen=127.0.0.1:2345 --headless=true --api-version=2 --accept-multiclient exec ./featherwings -- --debug --ignore-certificate-errors --config config.yml

build-darwin:
	GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -gcflags "all=-trimpath=$(CURDIR)" -o build/wings_darwin_arm64 -v wings.go
	GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -gcflags "all=-trimpath=$(CURDIR)" -o build/wings_darwin_amd64 -v wings.go

cross-build: clean build build-darwin

clean:
	rm -rf build/wings_*
	rm -rf dist/wings_linux_* dist/featherwings dist/*.deb dist/checksums.txt dist/.deb-*

deb:
	./scripts/build-deb.sh

deb-dev: ## Build featherwings-dev .deb for amd64 + arm64
	PACKAGE_CHANNEL=dev ./scripts/build-deb.sh

package: deb
	@if [ -n "$$NEXUS_USERNAME" ] && [ -n "$$NEXUS_PASSWORD" ]; then ./scripts/upload-debs.sh; fi

configure:
	go build -ldflags="-X github.com/mythicalltd/featherwings/system.Version=$(GIT_HEAD)"
	sudo ./featherwings configure

.PHONY: build build-darwin cross-build clean test debug rmdebug deb deb-dev package configure