# --------------------------------------------------------------------
# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
#
# WSO2 LLC. licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
# --------------------------------------------------------------------

.PHONY: generate-catalog validate-catalog it-coverage coverage-summary generate-codecov-config validate-codecov-config itit-unit it-standards it-scaffold it-framework-pin it-workspace it-testbench

generate-catalog: ## Generate docs/README.md policy catalog from metadata.json files
	python3 scripts/generate-policy-catalog.py

validate-catalog: ## Verify docs/README.md is up to date (used in CI)
	python3 scripts/generate-policy-catalog.py --validate

# Policy coverage comes from the integration suites, not from unit tests: `make it-coverage` builds the
# gateway with every policy's code instrumented, runs the suites against it, and writes the coverage
# of each policy to coverage/coverage.txt, the report Codecov uploads. A policy is credited with what
# its own suite runs, not with what other suites run of it. The instrumented policy engine
# exists only on the latest gateway, so it runs there. POLICIES, DB, BLOCK_PARALLEL and GATEWAY_POLICIES
# work as for `make it`. Raw counters are kept in coverage/raw, which is emptied first: the report
# merges everything beneath it, so counters of an earlier run would be counted again.
it-coverage: ## Run the integration suites with coverage and write coverage/coverage.txt
	rm -rf coverage/raw
	$(MAKE) it GATEWAY_VERSION=latest IT_COVERAGE_DIR=coverage/raw
	scripts/coverage/it-coverage-report.sh coverage/raw coverage

coverage-summary: ## Print policy-wise and global coverage from coverage/coverage.txt
	python3 scripts/coverage/summarize-coverage.py coverage/coverage.txt

generate-codecov-config: ## Regenerate the per-policy components in codecov.yml
	python3 scripts/coverage/generate-codecov-config.py

validate-codecov-config: ## Verify codecov.yml lists every policy (used in CI)
	python3 scripts/coverage/generate-codecov-config.py --validate

# Policy integration tests. Each policy owns a suite in policies/<name>/it, a Go module of its own,
# and the targets below run those suites. They need Docker and run against a released gateway image:
#   make it POLICIES=time-based-model-routing GATEWAY_VERSION=1.2.0
# POLICIES is a comma-separated list and defaults to every policy that has a suite. A major version
# released beside v1 has its suite in policies/<name>/v<N>/it and is selected as <name>/v<N>:
#   make it POLICIES=backend-jwt/v2 GATEWAY_VERSION=1.2.0
# DB limits the run
# to one database (sqlite, postgres or sqlserver); GATEWAY_HOST replaces the image repository prefix.
# One run builds the gateway once, on the base images of GATEWAY_VERSION, and every selected suite
# boots that build. It carries every policy of the repository; GATEWAY_POLICIES, a comma-separated
# list, narrows it. BLOCK_PARALLEL is the number of blocks, each with its own gateway, testbench and
# database, that run at once across all selected suites: as soon as one ends, the next starts.
# IT_TIMELINE, a file path, makes the run write how long each block took to that file, as JSON.
# The suites are Go modules that share one framework version, the one tests/it/go.mod requires. The
# workspace file tests/it/it.work joins them: it-workspace generates it from the suite folders, the
# targets below depend on that and select the file through GOWORK, and it is not committed. It is not
# named go.work, so a go command run in a policy's own module is left alone.
# Every block also boots the testbench, the container of mock services, built from api-platform's
# source rather than pulled (see scripts/it/testbench-image.py). make it uses the image named by
# APIP_IT_IMAGE_TESTBENCH, and builds one from api-platform main when that is unset, reusing an image
# of the same testbench already on the machine. API_PLATFORM_DIR, an api-platform checkout, builds
# the testbench of that checkout instead, uncommitted changes included.
GATEWAY_VERSION ?= 1.2.0
ifeq ($(strip $(BLOCK_PARALLEL)),)
override BLOCK_PARALLEL := 12
endif
IT_TIMELINE ?=
# A folder: build the gateway with coverage instrumentation and collect the suites' counters there.
IT_COVERAGE_DIR ?=
comma := ,
space := $(subst ,, )
IT_POLICIES = $(if $(POLICIES),$(subst $(comma),$(space),$(POLICIES)),$(patsubst policies/%/it/it-suite.yaml,%,$(wildcard policies/*/it/it-suite.yaml policies/*/v*/it/it-suite.yaml)))
IT_STANDARDS_IMPORTS = github.com/wso2/gateway-controllers/tests/it/
it it-unit it-standards: export GOWORK = $(abspath tests/it/it.work)
it it-unit it-standards: it-workspace

it: ## Build the gateway once, then run the integration suites of the selected policies against it
	@test -n "$(IT_POLICIES)" || { echo "no policy has an integration suite"; exit 2; }
	@test "$(BLOCK_PARALLEL)" -ge 1 2>/dev/null || { echo "BLOCK_PARALLEL must be a whole number of at least 1"; exit 2; }
	@if [ -z "$$APIP_IT_IMAGE_TESTBENCH" ]; then \
		APIP_IT_IMAGE_TESTBENCH=$$(python3 scripts/it/testbench-image.py local) || exit 1; \
		export APIP_IT_IMAGE_TESTBENCH; \
	fi; \
	echo "testbench image: $$APIP_IT_IMAGE_TESTBENCH"; \
	envfile=$$(mktemp); \
	(cd tests/it && go run ./cmd/build-gateway -policies-dir ../../policies -version $(GATEWAY_VERSION) \
		$(if $(GATEWAY_HOST),-host $(GATEWAY_HOST)) $(if $(GATEWAY_POLICIES),-policies "$(GATEWAY_POLICIES)") \
		$(if $(IT_COVERAGE_DIR),-coverage) -env-file "$$envfile") || { rm -f "$$envfile"; exit 1; }; \
	set -a; . "$$envfile"; set +a; rm -f "$$envfile"; \
	cd tests/it && go run ./cmd/run-suites -policies-dir ../../policies -policies "$(subst $(space),$(comma),$(IT_POLICIES))" \
		-version $(GATEWAY_VERSION) $(if $(GATEWAY_HOST),-host $(GATEWAY_HOST)) $(if $(DB),-db $(DB)) \
		$(if $(BLOCK_PARALLEL),-block-parallel $(BLOCK_PARALLEL)) $(if $(IT_TIMELINE),-timeline "$(abspath $(IT_TIMELINE))") \
		$(if $(IT_COVERAGE_DIR),-coverage-out "$(abspath $(IT_COVERAGE_DIR))")

it-unit: ## Run the unit tests of the shared steps and of the selected policies' own steps
	cd tests/it && go test ./... -count=1
	@for policy in $(IT_POLICIES); do \
		(cd policies/$$policy/it && go test ./steps/... -count=1) || exit 1; \
	done

it-testbench: ## Build the testbench image from api-platform (or API_PLATFORM_DIR) and print its name
	@python3 scripts/it/testbench-image.py local

it-workspace: ## Generate tests/it/it.work, the Go workspace of tests/it and every policy's suite module
	python3 scripts/it/generate-workspace.py

it-framework-pin: ## Check that tests/it/go.mod alone pins the framework version
	python3 scripts/it/check-framework-pin.py

it-standards: it-framework-pin ## Check the shared steps and the selected policies' suites against the framework standards
	cd tests/it && go tool standards -root common -unit-root common -steps common/steps \
		-scripts "" -suites "" -docs "" -approved-imports $(IT_STANDARDS_IMPORTS)
	@for policy in $(IT_POLICIES); do \
		(cd tests/it && go tool standards -root "" -unit-root "" -steps ../../policies/$$policy/it/steps \
			-features ../../policies/$$policy/it/features -suites ../../policies/$$policy/it/it-suite.yaml \
			-scripts "" -docs "" -approved-imports $(IT_STANDARDS_IMPORTS)) || exit 1; \
	done

it-scaffold: ## Create the integration suite skeleton for POLICY (policies/<POLICY>/it)
	@test -n "$(POLICY)" || { echo "usage: make it-scaffold POLICY=<policy name>"; exit 2; }
	python3 scripts/it/scaffold.py $(POLICY)
