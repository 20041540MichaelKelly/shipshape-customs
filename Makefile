VERSION ?= v0.1.0

.PHONY: build test vet lint demo docs dist

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o customs ./cmd/customs

test:
	go test ./...

vet:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

demo: build
	./examples/demo.sh

docs: build
	./customs rules --markdown > docs/rules.md

dist:
	@mkdir -p dist
	for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
		os=$${target%/*}; arch=$${target#*/}; ext=""; [ $$os = windows ] && ext=".exe"; \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
			-o dist/customs_$${os}_$${arch}$$ext ./cmd/customs; \
	done
