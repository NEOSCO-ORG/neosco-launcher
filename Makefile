.PHONY: build ui test check desktop desktop-test

build: ui
	CGO_ENABLED=0 go build -trimpath -o bin/neosco-launcher ./cmd/neosco-launcher

ui:
	npm --prefix ui ci --no-audit --no-fund
	npm --prefix ui run build

test: build
	go test ./...
	npm --prefix ui test

check: test
	test -z "$$(gofmt -l cmd internal ui/embed.go)"
	go vet ./...
	go test -race ./...
	npm --prefix ui run check
	npm --prefix ui run lint

desktop:
	cargo build --manifest-path desktop/src-tauri/Cargo.toml

desktop-test:
	cargo test --manifest-path desktop/src-tauri/Cargo.toml
