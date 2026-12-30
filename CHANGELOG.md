# Changelog

All notable changes to eve-labs are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases are tagged
`vX.Y.Z` from `main` (see [RELEASING.md](RELEASING.md)).

Add an entry under `[Unreleased]` when a change matters to someone using the labs or tools.
Group entries under `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed` or `Security`.
Write each one from the merged PR's Conventional Commit title. At release time the
`[Unreleased]` entries move to a new `## [X.Y.Z] - YYYY-MM-DD` section. The release workflow
publishes that section as the GitHub Release notes.

## [Unreleased]

### Added

- Release workflow (`.github/workflows/release.yml`): pushing a `vX.Y.Z` tag on `main`
  publishes a GitHub Release with that version's notes from this file.
- `scripts/release-notes.sh` to read and check this changelog.

### Removed

- The unused `empty_qemu_dirs` key in `eve-analyze inventory` output; older inventory files that
  contain it still load.
- pnpm scripts that duplicated the `make` lint/format/test targets (`pnpm fix-perms` stays),
  and the pass-through `make localize`, `localize-sync`, `analyze` and `analyze-scan` targets.
  Run `./scripts/eve-localize` and `./scripts/eve-analyze` directly.
- Biome and the `style.sh --ts` track (the repo has no JS/TS); prettier now formats the JSON
  files. Exclude lists trimmed to paths this repo has.
- eve-localize plugin API: the `--plugins` option, `$EVE_LOCALIZE_PLUGINS`, TOML dialect packs
  and the `plugin_dialects` record in `state.json`. New vendor dialects are in-tree modules.

### Fixed

- `images/linux/build.sh desktop` always builds a fresh server image first instead of reusing a
  leftover `server.qcow2`, which could belong to another Ubuntu version.
- `images/linux/build.sh` takes the Ubuntu codename from `UBUNTU_VERSION`, so `UBUNTU_VERSION=26.04`
  alone no longer builds 24.04. It stops with an error when a 24.04 or 26.04 version or
  codename is paired with another release.
- `images/linux/build.sh` no longer builds from a partially downloaded Ubuntu image. It checks the
  cached or new download against Ubuntu's `SHA256SUMS` and stops if a download doesn't match.
- eve-localize apply (including `--out` copies) uses the same sidecar directories as discovery:
  it follows the manifest `sidecar_dirs` and no longer picks up another lab's `_cfgs` folder.
- eve-localize rejects `--save-plan` when more than one lab is selected, before doing any work.
  It used to write no plan file and say nothing.
- eve-localize keeps the owner of the manifests, `site.example.toml`, `state.json` and
  `journal.json` it rewrites as root, so `discover --update` on the EVE host no longer leaves a
  root-owned manifest. Saved answers files keep their mode instead of going back to the default.
- `fix-lab-permissions.sh` keeps the exec bit on `scripts/eve-localize` and
  `scripts/eve-analyze`. If an earlier run already cleared it, see "Host maintenance" in the
  README for the one-time fix.

### Security

- Cartio lab: removed the collector accounts from the saved startup configs. Add them after first
  boot as described in `labs/cartio/README.md`; a test now rejects saves that contain them.
