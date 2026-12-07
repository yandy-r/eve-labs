# --- ycc:formatters managed block (do not edit by hand) ---
.PHONY: lint lint-modified lint-staged lint-unstaged lint-fix lint-fix-modified \
        format format-modified format-staged format-unstaged

lint:
	./scripts/style.sh lint

lint-modified:
	./scripts/style.sh lint --modified

lint-staged:
	./scripts/style.sh lint --staged

lint-unstaged:
	./scripts/style.sh lint --unstaged

lint-fix:
	./scripts/style.sh lint --fix

lint-fix-modified:
	./scripts/style.sh lint --fix --modified

format:
	./scripts/style.sh format

format-modified:
	./scripts/style.sh format --modified

format-staged:
	./scripts/style.sh format --staged

format-unstaged:
	./scripts/style.sh format --unstaged
# --- end ycc:formatters managed block ---

.PHONY: test check-labs release-check

test: check-labs localize-test localize-check release-check

check-labs:
	./scripts/check-labs.py

# CHANGELOG.md shape, and RELEASING.md's Current state table matches its block
# (scripts/release-state-update.sh; see RELEASING.md)
release-check:
	./scripts/release-notes.sh --check
	@drift="$$(./scripts/release-state-update.sh --render --dry-run)"; \
	if [ -n "$$drift" ]; then \
	  printf '%s\n' "$$drift"; \
	  echo "RELEASING.md table is out of date: run ./scripts/release-state-update.sh --render" >&2; \
	  exit 1; \
	fi

# eve-localize (scripts/eve-localize -> python/src/evelab/localize; guide: localize/README.md)
.PHONY: localize-check localize-test

localize-check:
	./scripts/eve-localize check --all --strict

# runs every Python test (common, localize, analyze)
localize-test:
	# Git hooks export GIT_DIR (and friends) to this process; clear them so tests that
	# run git in temp dirs cannot write into the checkout's repo, index or config.
	cd python && env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR \
	  -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_PREFIX \
	  python3 -I -B -m unittest discover -s tests -t .

.PHONY: fix-perms fix-perms-dry-run

fix-perms:
	./scripts/fix-lab-permissions.sh

fix-perms-dry-run:
	./scripts/fix-lab-permissions.sh --dry-run
