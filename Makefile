# Set the shell to bash always
SHELL := /bin/bash

REPO ?= ghcr.io/krateo-platformops/access-review
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# envtest control-plane version for the real-apiserver integration test.
ENVTEST_K8S_VERSION ?= 1.35.x

.PHONY: help
help: ## print this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: generate
generate: ## generate deepcopy methodsets and CRD manifests (also refreshed into the access-review-crds chart)
	cd apis && go generate -tags generate ./...
	cp crds/*.yaml helm/access-review-crds/templates/

.PHONY: build
build: ## build all packages
	go build ./...

.PHONY: test
test: ## run unit tests
	go test -race -cover ./...

.PHONY: test-integration
test-integration: ## run the real-apiserver (envtest) integration test
	KUBEBUILDER_ASSETS="$$(go run sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.23 use $(ENVTEST_K8S_VERSION) -p path)" \
		go test -tags integration -run TestCampaign_Envtest -v ./internal/controllers/campaign/...

.PHONY: lint
lint: ## run go vet
	go vet ./...

.PHONY: lint-charts
lint-charts: ## helm lint and render every chart (access-review, access-review-crds), with CHART_VERSION set to 0.0.0
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	  for c in helm/*/; do \
	    n="$$(basename "$$c")"; cp -R "$$c" "$$tmp/$$n"; \
	    sed -i.bak 's/CHART_VERSION/0.0.0/g' "$$tmp/$$n/Chart.yaml" "$$tmp/$$n/values.yaml"; \
	    helm lint --strict "$$tmp/$$n" && helm template "$$n" "$$tmp/$$n" >/dev/null || exit 1; \
	  done

.PHONY: test-charts
test-charts: ## helm unittest on the access-review chart (group strings in object names and subjects); needs the helm-unittest plugin
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	  cp -R helm/access-review "$$tmp/access-review"; \
	  sed -i.bak 's/CHART_VERSION/0.0.0/g' "$$tmp/access-review/Chart.yaml" "$$tmp/access-review/values.yaml"; \
	  helm unittest "$$tmp/access-review"

.PHONY: test-portal
test-portal: ## portal page: widgets against the real widget CRDs, and the RESTAction jq filters (needs helm, jq, python3 + pyyaml + jsonschema)
	python3 hack/test-portal.py

.PHONY: check-schema-global
check-schema-global: ## every closed values.schema.json declares an open `global` and renders with it injected (install-shaped)
	hack/schema-global-check.sh

.PHONY: image
image: ## build the container image
	docker build --build-arg VERSION=$(VERSION) -t $(REPO):$(VERSION) .

.PHONY: print-image
print-image: ## print the name of the image that `make image` builds
	@echo $(REPO):$(VERSION)

.PHONY: run
run: ## run the controller locally against the current kubeconfig
	go run main.go -debug

.PHONY: print-envtest-version
print-envtest-version: ## print the envtest Kubernetes version (used by CI)
	@echo $(ENVTEST_K8S_VERSION)
