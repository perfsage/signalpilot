# PyInstaller spec for the standalone signalpilot / kubectl-signalpilot binary.
#
# Build (from repo root, with the project installed in the active venv):
#   pyinstaller packaging/signalpilot.spec --distpath dist --workpath build --noconfirm
#
# Must be run natively on each target OS/arch — PyInstaller does not cross-compile.
# Produces a single-file executable at dist/signalpilot (dist/signalpilot.exe on Windows).
import os

from PyInstaller.utils.hooks import collect_all

block_cipher = None
REPO_ROOT = os.path.dirname(SPECPATH)

datas = [
    (
        os.path.join(REPO_ROOT, "src", "signalpilot", "report", "templates"),
        os.path.join("signalpilot", "report", "templates"),
    ),
    (
        os.path.join(REPO_ROOT, "src", "signalpilot", "report", "assets"),
        os.path.join("signalpilot", "report", "assets"),
    ),
]
binaries = []
hiddenimports = []

# These ship native extensions / plugin-style dynamic imports that PyInstaller's
# static analysis can miss — collect them explicitly. Their bundled test suites
# are excluded below to keep the binary lean.
for pkg in ("polars", "pyarrow", "kubernetes", "drain3", "ruptures", "uvicorn", "typer"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

excludes = [
    "pyarrow.tests",
    "kubernetes.test",
    "matplotlib",
    "pytest",
    "IPython",
]

a = Analysis(
    [os.path.join(SPECPATH, "pyinstaller_entry.py")],
    pathex=[os.path.join(REPO_ROOT, "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    cipher=block_cipher,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="signalpilot",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    codesign_identity=None,
    entitlements_file=None,
)
