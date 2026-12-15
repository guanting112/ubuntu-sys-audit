VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test fuzz e2e clean

# Static Linux binaries. CGO is off, so they do not depend on the host's glibc
# and the same file runs on every supported Ubuntu release. The macOS binaries
# hold only the fleet subcommand, for rolling up reports on the machine they
# were collected to: the scan reads a running Ubuntu host and exists only in
# the Linux builds.
build:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ubuntu-sys-audit-linux-amd64 .
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ubuntu-sys-audit-linux-arm64 .
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ubuntu-sys-audit-darwin-arm64 .
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/ubuntu-sys-audit-darwin-amd64 .
	cd dist && shasum -a 256 ubuntu-sys-audit-linux-* ubuntu-sys-audit-darwin-* > SHA256SUMS

# Unit tests need Linux, so on macOS they run in a container. They run as a non
# root user to match CI, where root only code paths are not exercised.
test:
	docker run --rm --user 1000:1000 -e HOME=/tmp -v "$(CURDIR)":/src -w /src golang:1.27 go test -buildvcs=false ./...

# Fuzzes every target at once for FUZZTIME each, in the same image as test.
FUZZTIME ?= 60s
fuzz:
	docker run --rm --user 1000:1000 -e HOME=/tmp -v "$(CURDIR)":/src -w /src golang:1.27 sh test/fuzz.sh $(FUZZTIME)

# Boots each Ubuntu release in Docker, plants fake indicators and checks the
# detections. Takes several minutes.
e2e:
	sh test/e2e/run.sh

clean:
	rm -rf dist
