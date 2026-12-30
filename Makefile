# Cross-platform Makefile for SwitchLite (Rust + Tauri v2) — Linux (Debian 12+ / Ubuntu 24/26+) & macOS 15/26+

SHELL        := /bin/bash
APP_NAME     := switchlite
CLI_NAME     := switchlite-cli
VERSION      := $(shell cat VERSION 2>/dev/null | tr -d '[:space:]')
BUILD_TIME   := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
UNAME_S      := $(shell uname -s)
UNAME_M      := $(shell uname -m)
TAILWIND_BIN := ./tools/tailwindcss
TW_VERSION   := v4.3.5

export PATH := $(HOME)/.cargo/bin:$(PATH)
export SWITCHLITE_BUILD_TIME := $(BUILD_TIME)

# Automatic selection of the standalone Tailwind CSS v4 binary for OS/architecture (no Node.js required)
ifeq ($(UNAME_S),Darwin)
  ifeq ($(UNAME_M),arm64)
    TW_ASSET := tailwindcss-macos-arm64
  else
    TW_ASSET := tailwindcss-macos-x64
  endif
else
  ifeq ($(UNAME_M),aarch64)
    TW_ASSET := tailwindcss-linux-arm64
  else
    TW_ASSET := tailwindcss-linux-x64
  endif
endif

define SYNC_VERSION_PY
import re, pathlib
ver = pathlib.Path("VERSION").read_text(encoding="utf-8").strip()
if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
    raise SystemExit(f"Invalid semantic version in VERSION: {ver!r}")
cargo = pathlib.Path("Cargo.toml")
cargo.write_text(re.sub(r'(?m)^version\s*=\s*"[^"]+"', f'version = "{ver}"', cargo.read_text(encoding="utf-8"), count=1), encoding="utf-8")
tauri = pathlib.Path("src-tauri/tauri.conf.json")
tauri.write_text(re.sub(r'"version"\s*:\s*"[^"]+"', f'"version": "{ver}"', tauri.read_text(encoding="utf-8"), count=1), encoding="utf-8")
print(f"Synced VERSION ({ver}) -> Cargo.toml, src-tauri/tauri.conf.json")
endef
export SYNC_VERSION_PY

.PHONY: help version sync-version bump-patch bump-minor bump-major tag all css test dev build build-cli deb bundle install clean check-deps

all: build

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[32m%-16s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

version: ## Print current semantic version from VERSION
	@echo "$(VERSION)"

sync-version: ## Sync VERSION into Cargo.toml and src-tauri/tauri.conf.json
	@python3 -c "$$SYNC_VERSION_PY"

bump-patch: ## Increment patch version (X.Y.Z -> X.Y.Z+1) and sync manifests
	@IFS=. read -r maj min pat < VERSION; next="$$maj.$$min.$$((pat + 1))"; echo "$$next" > VERSION; echo "VERSION bumped: $(VERSION) -> $$next"
	@$(MAKE) --no-print-directory sync-version

bump-minor: ## Increment minor version (X.Y.Z -> X.Y+1.0) and sync manifests
	@IFS=. read -r maj min pat < VERSION; next="$$maj.$$((min + 1)).0"; echo "$$next" > VERSION; echo "VERSION bumped: $(VERSION) -> $$next"
	@$(MAKE) --no-print-directory sync-version

bump-major: ## Increment major version (X.Y.Z -> X+1.0.0) and sync manifests
	@IFS=. read -r maj min pat < VERSION; next="$$((maj + 1)).0.0"; echo "$$next" > VERSION; echo "VERSION bumped: $(VERSION) -> $$next"
	@$(MAKE) --no-print-directory sync-version

tag: ## Create annotated git tag v$(VERSION)
	git tag -a "v$(VERSION)" -m "Release v$(VERSION)"
	@echo "Created tag v$(VERSION). Push with: git push origin v$(VERSION)"

# Automatically download standalone Tailwind CSS v4 if not present in ./tools/tailwindcss
$(TAILWIND_BIN):
	@mkdir -p ./tools
	@echo "Downloading Tailwind CSS $(TW_VERSION) ($(TW_ASSET))..."
	@curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/download/$(TW_VERSION)/$(TW_ASSET)" -o "$(TAILWIND_BIN)"
	@chmod +x "$(TAILWIND_BIN)"

css: $(TAILWIND_BIN) ## Compile and minify the Tailwind CSS v4 stylesheet
	$(TAILWIND_BIN) -i ./web/static/css/input.css -o ./web/static/css/app.css --minify

test: css ## Run the full Rust core test suite
	cargo test -p switchlite-core

dev: css ## Launch the Tauri v2 desktop app in development mode
	cd src-tauri && cargo tauri dev

build: css ## Build release desktop app (Tauri v2) and headless CLI binary
	cargo build --release --bin $(APP_NAME) --bin $(CLI_NAME)
	@echo "Built: target/release/$(APP_NAME) and target/release/$(CLI_NAME) (v$(VERSION))"

build-cli: css ## Build only the headless CLI binary (no GTK/WebKitGTK)
	cargo build --release --bin $(CLI_NAME)

deb: css ## Build Linux .deb package into dist/ (auto-cleans old bundles & staging dirs)
	cargo clean --release -p $(APP_NAME) -p switchlite-core -p $(CLI_NAME) 2>/dev/null || true
	rm -rf ./target/release/bundle/deb ./dist/*.deb
	cd src-tauri && cargo tauri build --bundles deb
	mkdir -p ./dist
	mv ./target/release/bundle/deb/*.deb ./dist/
	rm -rf ./target/release/bundle/deb
	@ls -lh ./dist/*.deb

bundle: css ## Build native installable packages into dist/ (.deb/.AppImage or .app/.dmg)
	cargo clean --release -p $(APP_NAME) -p switchlite-core -p $(CLI_NAME) 2>/dev/null || true
	mkdir -p ./dist
ifeq ($(UNAME_S),Darwin)
	rm -rf ./target/release/bundle/macos ./target/release/bundle/dmg ./dist/*.dmg
	cd src-tauri && cargo tauri build --bundles app,dmg
	mv ./target/release/bundle/dmg/*.dmg ./dist/
else
	rm -rf ./target/release/bundle/deb ./target/release/bundle/appimage ./dist/*.deb ./dist/*.AppImage
	cd src-tauri && cargo tauri build --bundles deb,appimage
	mv ./target/release/bundle/deb/*.deb ./dist/
	mv ./target/release/bundle/appimage/*.AppImage ./dist/
	rm -rf ./target/release/bundle/deb ./target/release/bundle/appimage
endif
	@ls -lh ./dist/

install: build ## Install SwitchLite locally (~/bin on Linux, /Applications on macOS)
ifeq ($(UNAME_S),Darwin)
	cd src-tauri && cargo tauri build --bundles app
	rm -rf "/Applications/switchlite.app"
	cp -R "./target/release/bundle/macos/switchlite.app" "/Applications/switchlite.app"
	mkdir -p "$(HOME)/bin" "$(HOME)/Library/Application Support/switchlite/firmware"
	install -m 0755 ./target/release/$(CLI_NAME) "$(HOME)/bin/$(CLI_NAME)"
	@echo "Installed: /Applications/switchlite.app and $(HOME)/bin/$(CLI_NAME) (v$(VERSION))"
else
	mkdir -p "$(HOME)/bin" "$(HOME)/.local/share/switchlite/firmware" "$(HOME)/.local/share/applications" "$(HOME)/.local/share/icons/hicolor/128x128/apps"
	install -m 0755 ./target/release/$(APP_NAME) "$(HOME)/bin/$(APP_NAME).new" && mv -f "$(HOME)/bin/$(APP_NAME).new" "$(HOME)/bin/$(APP_NAME)"
	install -m 0755 ./target/release/$(CLI_NAME) "$(HOME)/bin/$(CLI_NAME).new" && mv -f "$(HOME)/bin/$(CLI_NAME).new" "$(HOME)/bin/$(CLI_NAME)"
	install -m 0644 ./src-tauri/icons/128x128.png "$(HOME)/.local/share/icons/hicolor/128x128/apps/switchlite.png"
	printf '[Desktop Entry]\nType=Application\nName=SwitchLite\nComment=Lightweight Switch Controller\nExec=%s/bin/switchlite\nIcon=switchlite\nTerminal=false\nCategories=Network;Utility;\n' "$(HOME)" > "$(HOME)/.local/share/applications/switchlite.desktop"
	@echo "Installed: $(HOME)/bin/$(APP_NAME) v$(VERSION) + desktop launcher + $(HOME)/bin/$(CLI_NAME)"
endif

check-deps: ## Verify build prerequisites (Rust, Cargo, Tauri, GTK/WebKitGTK)
	@rustc --version && cargo --version && cargo tauri --version
ifeq ($(UNAME_S),Linux)
	@pkg-config --modversion gtk+-3.0 webkit2gtk-4.1 ayatana-appindicator3-0.1 librsvg-2.0
endif

clean: ## Remove build artifacts, dist/, and compiled CSS
	cargo clean
	rm -rf ./dist ./web/static/css/app.css
