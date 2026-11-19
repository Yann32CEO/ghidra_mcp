#!/usr/bin/env python3
"""Install our built extension for this user; retain a backup when replacing it."""

import argparse
import os
import shutil
import zipfile
from datetime import datetime
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument(
    "--ghidra",
    type=Path,
    default=Path(os.environ.get("GHIDRA_INSTALL_DIR", str(Path.home() / "Downloads/ghidra_12.2_PUBLIC"))),
)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
properties = dict(
    line.split("=", 1)
    for line in (args.ghidra / "Ghidra/application.properties").read_text().splitlines()
    if "=" in line and not line.startswith("#")
)
version = properties["application.version"]
archive = max(
    (root / "java/dist").glob(f"ghidra_{version}_*_GhidraMCP.zip"), key=lambda p: p.stat().st_mtime
)
destination = Path.home() / f".config/ghidra/ghidra_{version}_PUBLIC/Extensions"
destination.mkdir(parents=True, exist_ok=True)
previous = destination / "GhidraMCP"
if previous.exists():
    backup = (
        Path.home()
        / ".codex/scratchpads"
        / ("ghidra-mcp-extension-backup-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    )
    backup.mkdir(mode=0o700, parents=True)
    shutil.move(str(previous), backup / "GhidraMCP")
    print(f"Previous extension backed up: {backup}")
with zipfile.ZipFile(archive) as z:
    for name in z.namelist():
        target = (destination / name).resolve()
        if not target.is_relative_to(destination.resolve()):
            raise RuntimeError("Invalid archive path")
    z.extractall(destination)
print(f"Installed {archive.name} into {destination}")
print("In Ghidra CodeBrowser: File → Configure → Configure All Plugins → enable GhidraMCPPlugin.")
