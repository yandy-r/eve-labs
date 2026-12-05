#!/usr/bin/env bash
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [[ -L "$SCRIPT_PATH" ]]; do
  SCRIPT_BASE_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" >/dev/null 2>&1 && pwd)"
  SCRIPT_PATH="$(readlink "$SCRIPT_PATH")"

  if [[ "$SCRIPT_PATH" != /* ]]; then
    SCRIPT_PATH="${SCRIPT_BASE_DIR}/${SCRIPT_PATH}"
  fi
done
SCRIPT_DIR="$(cd -P "$(dirname "$SCRIPT_PATH")" >/dev/null 2>&1 && pwd)"

# shellcheck source=lib/modified-files.sh
source "$SCRIPT_DIR/lib/modified-files.sh"
# shellcheck source=lib/shellcheck-resolve.sh
source "$SCRIPT_DIR/lib/shellcheck-resolve.sh"

# Every track (TS/JS, docs, Python, shell) runs from the project root.
PROJECT_ROOT="$(detect_project_root)"
readonly PROJECT_ROOT

print_skip() {
  local section_name="$1"
  local reason="$2"
  echo "=== ${section_name} ==="
  echo "Skipping: ${reason}"
}

scope_noun() {
  case "${1:-all}" in
    staged) printf 'staged\n' ;;
    unstaged) printf 'unstaged\n' ;;
    *) printf 'modified\n' ;;
  esac
}

require_command() {
  local command_name="$1"

  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "Missing required command: ${command_name}" >&2
    return 1
  fi
}

# Node CLIs must come from the project's own node_modules so the version the
# lockfile pins is the version that runs. A bare `npx <tool>` silently falls back
# to a registry download or a stale ~/.npm/_npx cache entry whenever node_modules
# is missing, which lints against an arbitrary version and disagrees with CI.
resolve_node_bin() {
  local bin_name="$1"
  local package_name="$2"

  local search_dir="$PROJECT_ROOT"
  local previous_dir=''
  while [[ -n "$search_dir" && "$search_dir" != "$previous_dir" ]]; do
    if [[ -x "$search_dir/node_modules/.bin/$bin_name" ]]; then
      printf '%s\n' "$search_dir/node_modules/.bin/$bin_name"
      return 0
    fi

    previous_dir="$search_dir"
    search_dir="$(dirname "$search_dir")"
  done

  echo "Missing local ${bin_name} (package ${package_name}): no node_modules/.bin/${bin_name} in ${PROJECT_ROOT} or any parent directory." >&2
  echo "Run your package manager's install (for example 'pnpm install') so lint and format use the lockfile-pinned version." >&2
  echo "Refusing to fall back to 'npx', which resolves an arbitrary version and disagrees with CI." >&2
  return 1
}

# Run a Node CLI out of the project's node_modules/.bin, with the project root as cwd.
run_node_tool() {
  local bin_name="$1"
  local package_name="$2"
  shift 2

  local tool_bin
  tool_bin="$(resolve_node_bin "$bin_name" "$package_name")" || return 1

  (cd "$PROJECT_ROOT" && "$tool_bin" "$@")
}

run_biome() { run_node_tool biome "@biomejs/biome" "$@"; }
run_prettier() { run_node_tool prettier prettier "$@"; }
run_markdownlint() { run_node_tool markdownlint markdownlint-cli "$@"; }

# Run a command from the project root (Python and shell tools).
in_root() { (cd "$PROJECT_ROOT" && "$@"); }

relativize_paths() {
  local base_dir="${1%/}"
  shift

  local path_value
  for path_value in "$@"; do
    if [[ "$path_value" == "$base_dir/"* ]]; then
      printf '%s\n' "${path_value#"$base_dir"/}"
    elif [[ "$path_value" == "$base_dir" ]]; then
      printf '.\n'
    fi
  done
}

# collect_files OUT_ARRAY GIT_SCOPE LABEL NOUN SUFFIX...
#   Fill OUT_ARRAY with root-relative paths ending in SUFFIX: the files modified
#   in GIT_SCOPE, or every repo file when GIT_SCOPE is empty. When nothing
#   matches, print a "=== LABEL ===" section saying so and return 1.
collect_files() {
  local -n _collected_files="$1"
  local git_scope="$2"
  local label="$3"
  local noun="$4"
  shift 4

  local -a absolute_files=()
  if [[ -n "$git_scope" ]]; then
    mapfile -t absolute_files < <(list_modified_repo_paths "$git_scope" "" "$@")
  else
    mapfile -t absolute_files < <(list_repo_paths "" "$@")
  fi

  if (( ${#absolute_files[@]} == 0 )); then
    echo "=== ${label} ==="
    if [[ -n "$git_scope" ]]; then
      echo "No $(scope_noun "$git_scope") ${noun}."
    else
      echo "No ${noun} found."
    fi
    return 1
  fi

  mapfile -t _collected_files < <(relativize_paths "$PROJECT_ROOT" "${absolute_files[@]}")
}

# Ignore-aware detection: dir_has_source_suffix (from excludes.sh, sourced via
# modified-files.sh) enumerates the same set the linters see and skips
# STYLE_EXCLUDES, so a stray file inside node_modules/dist/vendor never flips a
# detect_*_project result.
detect_docs_project() {
  local config
  for config in .markdownlint.json .markdownlint.jsonc .markdownlint.yaml .markdownlint.yml \
    .prettierrc .prettierrc.json .prettierrc.yml .prettierrc.yaml; do
    [[ -f "$PROJECT_ROOT/$config" ]] && return 0
  done

  dir_has_source_suffix "$PROJECT_ROOT" ".md" ".mdx" ".yaml" ".yml" ||
    (docs_track_uses_json_files && dir_has_source_suffix "$PROJECT_ROOT" ".json" ".jsonc")
}

detect_python_project() {
  [[ -f "$PROJECT_ROOT/pyproject.toml" ]] ||
    [[ -f "$PROJECT_ROOT/requirements.txt" ]] ||
    [[ -f "$PROJECT_ROOT/setup.py" ]] ||
    dir_has_source_suffix "$PROJECT_ROOT" ".py" ".pyi"
}

detect_ts_project() {
  compgen -G "$PROJECT_ROOT/tsconfig*.json" >/dev/null ||
    [[ -f "$PROJECT_ROOT/biome.json" ]] ||
    [[ -f "$PROJECT_ROOT/biome.jsonc" ]] ||
    dir_has_source_suffix "$PROJECT_ROOT" ".ts" ".tsx" ".mts" ".cts" ".js" ".jsx" ".mjs" ".cjs"
}

docs_track_uses_json_files() {
  ! detect_ts_project
}

docs_track_label() {
  if docs_track_uses_json_files; then
    printf 'Docs/JSON/YAML\n'
  else
    printf 'Docs\n'
  fi
}

docs_owned_suffixes() {
  printf '%s\n' ".md" ".mdx" ".yaml" ".yml"
  if docs_track_uses_json_files; then
    printf '%s\n' ".json" ".jsonc"
  fi
}

ts_owned_suffixes() {
  printf '%s\n' ".ts" ".tsx" ".js" ".jsx" ".mjs" ".cjs" ".mts" ".cts" ".css" ".json" ".jsonc"
}

# Each track takes MODE (check = lint, fix = lint --fix, format) and GIT_SCOPE
# (empty = every repo file).

run_ts_track() {
  local mode="$1"
  local git_scope="$2"
  local exit_code=0

  if [[ ! -f "$PROJECT_ROOT/package.json" ]]; then
    print_skip "TypeScript/JavaScript" "no package.json found in ${PROJECT_ROOT}"
    return 0
  fi

  local -a suffixes=() files=()
  mapfile -t suffixes < <(ts_owned_suffixes)
  collect_files files "$git_scope" "TypeScript/JavaScript" "frontend source or JSON files" \
    "${suffixes[@]}" || return 0

  echo "=== TypeScript/JavaScript: biome ==="
  case "$mode" in
    check) run_biome ci "${files[@]}" || exit_code=1 ;;
    fix) run_biome check --fix "${files[@]}" || exit_code=1 ;;
    format)
      run_biome format --write "${files[@]}" || exit_code=1
      run_biome check --fix "${files[@]}" || exit_code=1
      ;;
  esac

  return "$exit_code"
}

run_docs_track() {
  local mode="$1"
  local git_scope="$2"
  local exit_code=0
  local label
  label="$(docs_track_label)"

  if ! detect_docs_project; then
    print_skip "$label" "no docs-owned files or docs config found in ${PROJECT_ROOT}"
    return 0
  fi

  local -a suffixes=() files=()
  mapfile -t suffixes < <(docs_owned_suffixes)
  collect_files files "$git_scope" "$label" "docs files" "${suffixes[@]}" || return 0

  if [[ "$mode" != format ]]; then
    local -a markdownlint_args=()
    if [[ -f "$PROJECT_ROOT/.markdownlintignore" ]]; then
      markdownlint_args+=(--ignore-path "$PROJECT_ROOT/.markdownlintignore")
    fi
    local candidate
    for candidate in .markdownlint.json .markdownlint.jsonc .markdownlint.yaml .markdownlint.yml; do
      if [[ -f "$PROJECT_ROOT/$candidate" ]]; then
        markdownlint_args+=(--config "$PROJECT_ROOT/$candidate")
        break
      fi
    done
    if [[ "$mode" == fix ]]; then
      markdownlint_args+=(--fix)
    fi

    local -a markdown_files=()
    local file
    for file in "${files[@]}"; do
      case "$file" in
        *.md | *.mdx) markdown_files+=("$file") ;;
      esac
    done

    echo "=== Markdown: markdownlint ==="
    if (( ${#markdown_files[@]} == 0 )); then
      echo "No Markdown files to lint."
    else
      run_markdownlint "${markdownlint_args[@]}" "${markdown_files[@]}" || exit_code=1
    fi
  fi

  local -a prettier_args=()
  if [[ -f "$PROJECT_ROOT/.prettierignore" ]]; then
    prettier_args+=(--ignore-path "$PROJECT_ROOT/.prettierignore")
  fi
  if [[ -f "$PROJECT_ROOT/.prettierrc" ]]; then
    prettier_args+=(--config "$PROJECT_ROOT/.prettierrc")
  fi
  if [[ "$mode" == check ]]; then
    prettier_args+=(--check)
  else
    prettier_args+=(--write)
  fi

  echo "=== Docs: prettier ==="
  run_prettier "${prettier_args[@]}" "${files[@]}" || exit_code=1

  return "$exit_code"
}

run_python_track() {
  local mode="$1"
  local git_scope="$2"
  local exit_code=0

  if ! detect_python_project; then
    print_skip "Python" "no Python files or config found in ${PROJECT_ROOT}"
    return 0
  fi

  if [[ "$mode" != format ]]; then
    require_command ruff || return 1
  fi
  require_command black || return 1

  # Whole-repo runs hand "." to ruff and black so their own discovery applies.
  local -a targets=(.)
  if [[ -n "$git_scope" ]]; then
    collect_files targets "$git_scope" "Python" "Python files" ".py" ".pyi" || return 0
  fi

  if [[ "$mode" != format ]]; then
    echo "=== Python: ruff ==="
    if [[ "$mode" == fix ]]; then
      in_root ruff check --fix "${targets[@]}" || exit_code=1
    else
      in_root ruff check "${targets[@]}" || exit_code=1
    fi
  fi

  echo "=== Python: black ==="
  if [[ "$mode" == check ]]; then
    in_root black --check "${targets[@]}" || exit_code=1
  else
    in_root black "${targets[@]}" || exit_code=1
  fi

  return "$exit_code"
}

run_shell_lint() {
  local git_scope="$1"

  resolve_shellcheck_bin || return 1

  local -a files=()
  collect_files files "$git_scope" "Shell" "shell scripts" ".sh" || return 0

  echo "=== Shell: shellcheck ==="
  in_root "$SHELLCHECK_BIN" --severity=warning "${files[@]}"
}

style_usage() {
  cat <<'EOF'
Usage: style.sh <command> [options]

Commands:
  lint     Run linters for the current project root
  format   Format files for the current project root

Git scope flags (mutually exclusive; accepted by lint and format):
  --modified   All modified files: staged + unstaged + untracked
  --staged     Only files staged in the git index
  --unstaged   Only unstaged working-tree changes + untracked files

Examples:
  style.sh lint --fix --python
  style.sh format --modified --docs
  style.sh lint --staged --shell --python
  style.sh format --unstaged --docs
EOF
}

lint_usage() {
  cat <<'EOF'
Usage: style.sh lint [--fix] [--modified|--staged|--unstaged] [--ts] [--docs] [--python] [--shell] [--all]

Environment overrides:
  PROJECT_ROOT       Explicit project root. Defaults to the git root for $PWD.

Options:
  --fix       Apply auto-fixes where supported
  --modified  Limit file-based linting to all modified files (staged + unstaged + untracked)
  --staged    Limit file-based linting to files staged in the git index
  --unstaged  Limit file-based linting to unstaged working-tree changes + untracked files
  --ts        TypeScript / JavaScript / JSON only (biome)
  --docs      Docs only (Markdown/YAML; JSON/JSONC when no TS/JS track is detected)
  --python    Python only (ruff + black --check)
  --shell     Shell scripts only (shellcheck)
  --all       All supported lint checks (default)

--modified, --staged, and --unstaged are mutually exclusive.
EOF
}

format_usage() {
  cat <<'EOF'
Usage: style.sh format [--modified|--staged|--unstaged] [--ts] [--docs] [--python] [--all]

Environment overrides:
  PROJECT_ROOT       Explicit project root. Defaults to the git root for $PWD.

Options:
  --modified  Limit file-based formatting to all modified files (staged + unstaged + untracked)
  --staged    Limit file-based formatting to files staged in the git index
  --unstaged  Limit file-based formatting to unstaged working-tree changes + untracked files
  --ts        TypeScript / JavaScript / JSON only (biome)
  --docs      Docs only (Markdown/YAML; JSON/JSONC when no TS/JS track is detected)
  --python    Python only (black)
  --all       All supported formatters (default)

--modified, --staged, and --unstaged are mutually exclusive.
EOF
}

_set_git_scope_or_die() {
  local -n _scope_ref="$1"
  local new_scope="$2"
  local usage_fn="$3"

  if [[ -n "$_scope_ref" ]]; then
    echo "Cannot combine --modified, --staged, and --unstaged (already set to '${_scope_ref}')." >&2
    "$usage_fn" >&2
    exit 1
  fi
  _scope_ref="$new_scope"
}

# run_style_command lint|format ARGS...
#   lint and format share flag parsing; --fix and --shell are lint-only.
run_style_command() {
  local command="$1"
  shift
  local usage_fn="${command}_usage"
  local mode=check
  if [[ "$command" == format ]]; then
    mode=format
  fi
  local git_scope=""
  local run_ts=0
  local run_docs=0
  local run_python=0
  local run_shell=0
  local exit_code=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --modified) _set_git_scope_or_die git_scope all "$usage_fn" ;;
      --staged) _set_git_scope_or_die git_scope staged "$usage_fn" ;;
      --unstaged) _set_git_scope_or_die git_scope unstaged "$usage_fn" ;;
      --ts) run_ts=1 ;;
      --docs) run_docs=1 ;;
      --python) run_python=1 ;;
      --all) run_ts=1; run_docs=1; run_python=1; run_shell=1 ;;
      --fix | --shell)
        if [[ "$command" != lint ]]; then
          echo "Unknown arg for ${command}: $1" >&2
          "$usage_fn" >&2
          exit 1
        fi
        if [[ "$1" == --fix ]]; then mode=fix; else run_shell=1; fi
        ;;
      --help | -h) "$usage_fn"; exit 0 ;;
      *) echo "Unknown arg for ${command}: $1" >&2; "$usage_fn" >&2; exit 1 ;;
    esac
    shift
  done

  # There is no shell formatter; format only runs the other tracks.
  if [[ "$command" == format ]]; then
    run_shell=0
  fi
  if (( !run_ts && !run_docs && !run_python && !run_shell )); then
    run_ts=1
    run_docs=1
    run_python=1
    if [[ "$command" == lint ]]; then
      run_shell=1
    fi
  fi

  if (( run_ts )); then
    run_ts_track "$mode" "$git_scope" || exit_code=1
  fi
  if (( run_docs )); then
    run_docs_track "$mode" "$git_scope" || exit_code=1
  fi
  if (( run_python )); then
    run_python_track "$mode" "$git_scope" || exit_code=1
  fi
  if (( run_shell )); then
    run_shell_lint "$git_scope" || exit_code=1
  fi

  if [[ "$command" == format ]] && (( exit_code == 0 )); then
    echo "All formatting complete."
  fi
  exit "$exit_code"
}

main() {
  if (( $# == 0 )); then
    style_usage
    exit 1
  fi

  local command="$1"
  shift

  case "$command" in
    lint | format)
      run_style_command "$command" "$@"
      ;;
    --help | -h | help)
      style_usage
      ;;
    *)
      echo "Unknown command: $command" >&2
      style_usage >&2
      exit 1
      ;;
  esac
}

main "$@"
