.PHONY: test e2e build pi release gif deploy

BIN := dist/lazypivpn-linux-arm64
# Shown by `lazypivpn --version`. The release workflow passes the tag.
# A tag name can hold shell characters, so only plain ones are kept.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | tr -cd 'A-Za-z0-9._-')
LDFLAGS := -s -w -X main.version=$(VERSION)

test:
	go test ./... && go vet ./...

# The real program on a real PiVPN in containers, about 2 minutes (needs Docker).
e2e:
	test/e2e/run.sh

build:
	go build -ldflags "$(LDFLAGS)" -o dist/lazypivpn ./cmd/lazypivpn

pi:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/lazypivpn

# Release binaries for GitHub, plus their checksums: dist/release/.
# armv6 also runs on armv7 (every Pi with a 32-bit OS).
release: test
	rm -rf dist/release && mkdir -p dist/release
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/release/lazypivpn-linux-arm64 ./cmd/lazypivpn
	GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/release/lazypivpn-linux-armv6 ./cmd/lazypivpn
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/release/lazypivpn-linux-amd64 ./cmd/lazypivpn
	cd dist/release && sha256sum lazypivpn-linux-* > SHA256SUMS

# Records docs/img/demo.gif from docs/demo.tape (needs Docker).
VHS := ghcr.io/charmbracelet/vhs:v2.0.1
gif:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/gif/lazypivpn ./cmd/lazypivpn
	docker run --rm -u "$$(id -u):$$(id -g)" -e HOME=/tmp -e TZ=Europe/Amsterdam \
		-e PATH=/vhs/dist/gif:/usr/local/bin:/usr/bin:/bin -v "$(CURDIR):/vhs" $(VHS) docs/demo.tape

# Copies the arm64 binary to the target named in .env (LAZYPIVPN_DEPLOY_TARGET=user@host).
deploy: pi
	@target=$$(sed -n 's/^LAZYPIVPN_DEPLOY_TARGET=//p' .env 2>/dev/null | tail -n1 | tr -d '\r "'); \
	if [ -z "$$target" ]; then echo "LAZYPIVPN_DEPLOY_TARGET is not set in .env" >&2; exit 1; fi; \
	case "$$target" in -*) echo "invalid deploy target (starts with '-')" >&2; exit 1;; esac; \
	if ! printf '%s' "$$target" | grep -Eq '^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$$'; then \
		echo "invalid deploy target: must look like user@host" >&2; exit 1; fi; \
	scp -- $(BIN) "$$target:lazypivpn.new" && \
	echo "Local sha256: $$(sha256sum $(BIN) | cut -d' ' -f1)" && \
	echo "Copied to ~/lazypivpn.new. On the server run:" && \
	echo "  sha256sum ~/lazypivpn.new    # must match the local sha256 above" && \
	echo "  sudo install -m 0755 ~/lazypivpn.new /usr/local/bin/lazypivpn"
