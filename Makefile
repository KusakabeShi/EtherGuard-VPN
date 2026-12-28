PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
FULLTAG ?= $(shell git describe)
SOURCES := $(shell find . -path ./vendor -prune -o -name "*.go" -print)
export GO111MODULE := on

all: generate-version-and-build

MAKEFLAGS += --no-print-directory

generate-version-and-build:
	git config --global  --add safe.directory "$(abspath .)"
	@export GIT_CEILING_DIRECTORIES="$(realpath $(CURDIR)/..)" && \
	tag="$$(git describe --tags --abbrev=0 2>/dev/null)" && \
	ver="$$(printf 'package main\n\nvar Version = "%s"\n' "$$tag")" && \
	[ "$$(cat version.go 2>/dev/null)" != "$$ver" ] && \
	echo "$$ver" > version.go || true
	@$(MAKE) etherguard-go

etherguard-go: $(SOURCES)
	go mod download && \
	go mod tidy && \
	go mod vendor && \
	go build -v -ldflags '-X main.Version=$(FULLTAG)' -o "$@"

etherguard-go-static: $(SOURCES)
	go mod download && \
	go mod tidy && \
	go mod vendor && \
	CGO_ENABLED=0 go build -a -trimpath -ldflags '-X main.Version=$(FULLTAG) -s -w -extldflags "-static"'  -v -o "$@"

vpp:
	@export GIT_CEILING_DIRECTORIES="$(realpath $(CURDIR)/..)" && \
	tag="$$(git describe --tags --abbrev=0 2>/dev/null)" && \
	fulltag="$$(git describe 2>/dev/null)" && \
	ver="$$(printf 'package main\n\nvar Version = "%s"\n' "$$tag")" && \
	[ "$$(cat version.go 2>/dev/null)" != "$$ver" ] && \
	echo "$$ver" > version.go || true
	@$(MAKE) etherguard-go-vpp

etherguard-go-vpp: export CGO_CFLAGS ?= -I/usr/include/memif
etherguard-go-vpp: $(SOURCES)
	go mod download && \
	go mod tidy && \
	go mod vendor && \
	patch -p0 -i govpp_remove_crcstring_check.patch && \
	go build -v -tags vpp -ldflags '-X main.Version=$(FULLTAG)' -o "$@"

static:
	@export GIT_CEILING_DIRECTORIES="$(realpath $(CURDIR)/..)" && \
	tag="$$(git describe --tags --abbrev=0 2>/dev/null)" && \
	fulltag="$$(git describe 2>/dev/null)" && \
	ver="$$(printf 'package main\n\nvar Version = "%s"\n' "$$tag")" && \
	[ "$$(cat version.go 2>/dev/null)" != "$$ver" ] && \
	echo "$$ver" > version.go || true
	@$(MAKE) etherguard-go-static

install: etherguard-go
	@install -v -d "$(DESTDIR)$(BINDIR)" && install -v -m 0755 "$<" "$(DESTDIR)$(BINDIR)/etherguard-go"

test:
	go test -v ./...
	cd wireguard-go && go test ./conn ./device ./replay ./ratelimiter ./tai64n

clean:
	rm -f etherguard-go
	rm -f etherguard-go-static
	rm -f etherguard-go-vpp

.PHONY: all clean test install generate-version-and-build
