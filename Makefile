BINARY  := lowtide
VERSION := 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)
GO      ?= go

.PHONY: build cross vet fmt clean

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

cross:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 .
	@ls -lh dist

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

clean:
	rm -f $(BINARY)
	rm -rf dist
