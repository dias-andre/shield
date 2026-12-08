BINARY_NAME=shield
DAEMON_NAME=shieldd
VERSION=0.2.0
LDFLAGS=-ldflags="-s -w"

PLATFORMS=linux
ARCHITECTURES=amd64 arm64

PROTOC_GEN_GO_VERSION=v1.36.12
PROTOC_GEN_GO_GRPC_VERSION=v1.6.2
TOOLS_DIR=$(CURDIR)/target/tools
PROTO_FILES=$(shell find proto -name '*.proto')
MODULE=github.com/dias-andre/shield

.PHONY: release proto test

release:
	@echo "Cleaning build dir..."
	rm -rf target/dist/
	mkdir -p target/dist/
	@for os in $(PLATFORMS); do \
		for arch in $(ARCHITECTURES); do \
			echo "Building for $$os/$$arch..."; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build $(LDFLAGS) -o target/dist/$(BINARY_NAME) ./cmd/shield; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 go build $(LDFLAGS) -o target/dist/$(DAEMON_NAME) ./cmd/shieldd; \
			tar -czvf target/dist/$(BINARY_NAME)_$(VERSION)_$${os}_$${arch}.tar.gz -C target/dist $(BINARY_NAME) $(DAEMON_NAME); \
			rm -f target/dist/$(BINARY_NAME) target/dist/$(DAEMON_NAME); \
		done \
	done
	@cd target/dist && sha256sum *.tar.gz > sha256sums.txt
	@echo "BUILD OK."

proto:
	GOBIN=$(TOOLS_DIR) go install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	GOBIN=$(TOOLS_DIR) go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)
	rm -rf internal/gen
	PATH="$(TOOLS_DIR):$$PATH" protoc -I proto \
		--go_out=. --go_opt=module=$(MODULE) \
		--go-grpc_out=. --go-grpc_opt=module=$(MODULE) \
		$(PROTO_FILES)

test:
	go test -race ./...
