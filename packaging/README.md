# Packaging SignalPilot as a standalone binary / krew plugin

SignalPilot ships as a Python package (`pip install`), but `kubectl` plugins
distributed via [krew](https://krew.sigs.k8s.io/) are expected to be
self-contained executables with no runtime dependencies. Because SignalPilot
pulls in native-extension deps (`numpy`, `scipy`, `pyarrow`, `polars`,
`kubernetes` client), we freeze it into a single-file executable per
platform with [PyInstaller](https://pyinstaller.org/), rather than shipping a
thin wrapper that expects the user to already have Python installed.

## Files

| File | Purpose |
|------|---------|
| `packaging/pyinstaller_entry.py` | Entry point PyInstaller freezes (`app()` from `signalpilot.cli`) |
| `packaging/signalpilot.spec` | PyInstaller build spec — bundles the report Jinja2 templates + logo asset, and collects native/plugin-style deps (`polars`, `pyarrow`, `kubernetes`, `drain3`, `ruptures`, `uvicorn`, `typer`) that PyInstaller's static analysis can miss |
| `packaging/krew/signalpilot.yaml.tmpl` | krew plugin manifest template (`$VERSION`, `$<PLATFORM>_SHA256` placeholders) |
| `scripts/generate_krew_manifest.py` | Renders the template into a real manifest using the sha256 of each release archive |

## Building a binary locally

Must be run **natively on each target OS/arch** — PyInstaller does not
cross-compile.

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[build]"        # installs signalpilot + pyinstaller
pyinstaller packaging/signalpilot.spec --noconfirm
./dist/signalpilot --help        # sanity check (dist/signalpilot.exe on Windows)
```

## How releases work

Pushing a tag matching `v*.*.*` triggers `.github/workflows/release.yml`:

1. **`pypi-publish`** — builds the sdist/wheel (version comes from the git tag
   via `hatch-vcs` — nothing to bump in `pyproject.toml`) and publishes to
   PyPI as `perfsage-signalpilot` (best-effort; see the Trusted Publishing
   setup note below).
2. **`build-binaries`** — a matrix job builds a native binary on each of
   `macos-14` (darwin/arm64), `macos-13` (darwin/amd64), `ubuntu-24.04`
   (linux/amd64), `ubuntu-24.04-arm` (linux/arm64), and `windows-latest`
   (windows/amd64), then packages `<binary> + LICENSE` into
   `signalpilot_<os>_<arch>.tar.gz` (`.zip` on Windows).
3. **`krew-manifest`** — downloads all archives, computes their sha256, and
   renders `packaging/krew/signalpilot.yaml.tmpl` into a real manifest.
4. **`krew-index-pr`** — (once set up, see below) opens/updates a PR against
   `kubernetes-sigs/krew-index` with the new manifest. Skipped silently if
   the one-time fork/token setup hasn't been done yet.
5. **`github-release`** — publishes one GitHub Release with the wheel/sdist,
   all platform archives, and the rendered `signalpilot.yaml`.

Every one of these runs on every tag push — there's no separate "publish"
step to remember to trigger manually.

## Testing the krew manifest locally

Download the rendered `signalpilot.yaml` and the archive for your platform
from the GitHub Release, then:

```bash
kubectl krew install --manifest=signalpilot.yaml --archive=signalpilot_darwin_arm64.tar.gz
kubectl signalpilot --help
kubectl krew uninstall signalpilot
```

Use `KREW_OS=windows KREW_ARCH=amd64 kubectl krew install --manifest=...` to
test a `platforms` entry for an OS/arch you're not currently on (this only
validates the manifest resolves the right entry — it won't run a
cross-platform binary).

## Submitting to krew-index

### First-time submission (manual, one-time)

1. Fork [`kubernetes-sigs/krew-index`](https://github.com/kubernetes-sigs/krew-index).
2. Tag+push a release, download the generated `signalpilot.yaml` from the
   GitHub Release, and verify it locally (see above).
3. Copy it into `plugins/signalpilot.yaml` in your fork and open a PR per the
   [submission checklist](https://krew.sigs.k8s.io/docs/developer-guide/release/submitting-to-krew/)
   (open-source license ✅ already at `/LICENSE`, semver git tag ✅, locally tested ✅).

### Automating subsequent updates (one-time CI setup)

Once the plugin is in the index, every new release needs `plugins/signalpilot.yaml`
in krew-index bumped to the new `version`/`sha256`. The `krew-index-pr` job in
`.github/workflows/release.yml` does this automatically — it's skipped until
you configure:

1. A **fine-grained personal access token** (or GitHub App token) that can
   read `kubernetes-sigs/krew-index` and push to your fork of it — repo
   permission `Contents: Read and write` + `Pull requests: Read and write`
   on the fork. Store it as the repo secret **`KREW_INDEX_TOKEN`**.
2. A repo **variable** (not secret) **`KREW_INDEX_FORK`** set to your fork's
   `owner/repo`, e.g. `perfsage/krew-index`.

Once both exist, every tagged release opens/updates a PR against
`kubernetes-sigs/krew-index:master` with the new manifest — no manual step.

## Known caveat: PyPI naming + versioning

`signalpilot` (no prefix) is already registered on PyPI by an unrelated
project (`SignalPilot-Labs/signalpilot-cli`), so this project publishes under
`perfsage-signalpilot` instead (`[project.name]` in `pyproject.toml`; the
importable module stays `signalpilot`, and `pip install perfsage-signalpilot`
still gives you the `signalpilot` command). `perfsage-signalpilot` itself
already has a `1.0.0` release on PyPI from before this pipeline existed —
tag your next release `> v1.0.0` (e.g. `v1.0.1`) so it's the version `pip`
resolves by default. The `pypi-publish` job is kept non-fatal
(`continue-on-error: true`) only because PyPI Trusted Publishing needs a
one-time setup at
https://pypi.org/manage/project/perfsage-signalpilot/settings/publishing/
(add publisher: this repo, workflow `release.yml`) — until that's done the
PyPI step 403s but the binary/krew release still ships.
