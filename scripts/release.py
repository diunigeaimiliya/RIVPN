"""Check, bump or package a RIVPN release."""
import argparse
import base64
import gzip
import hashlib
import io
import os
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
sys.path.insert(0, str(ROOT))
METADATA = ("VERSION", "install.sh", "README.md", "CHANGELOG.md")
REPOSITORY = "https://github.com/diunigeaimiliya/RIVPN"
DOWNLOAD = REPOSITORY + "/releases/download/"
PLACEHOLDER = "<!-- 请在此填写本次更新内容 -->"


def metadata():
    files = {}
    for name in METADATA:
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or symlinked version file: {name}")
        files[name] = path.read_text(encoding="utf-8")
    return files


def check_version(files):
    version = files["VERSION"].removesuffix("\n")
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError("VERSION must contain one major.minor.patch version")
    tag = "v" + version
    assignments = re.findall(r"^release=(.*)$", files["install.sh"], re.MULTILINE)
    if assignments != [tag]:
        raise ValueError(f"install.sh must contain exactly one release={tag}")

    readme = files["README.md"]
    if not readme.startswith(f"# RIVPN · {tag}\n"):
        raise ValueError(f"README.md title must match {tag}")
    links = re.findall(re.escape(DOWNLOAD) + r"([^/\s]+)", readme)
    if set(links) != {tag} or f"{DOWNLOAD}{tag}/rivpn-install.sh" not in readme:
        raise ValueError(f"README.md installer and download URLs must use {tag}")

    sections = re.split(r"^## ", files["CHANGELOG.md"], flags=re.MULTILINE)[1:]
    if not sections or not sections[0].startswith(f"{tag} · "):
        raise ValueError(f"First CHANGELOG.md heading must match {tag}")
    heading, _, body = sections[0].partition("\n")
    stamp = heading.split(" · ", 1)[1]
    if len(stamp) != 10 or date.fromisoformat(stamp).isoformat() != stamp:
        raise ValueError("Use YYYY-MM-DD for the changelog date")
    if not body.strip() or PLACEHOLDER in body:
        raise ValueError(f"Complete the {tag} notes in CHANGELOG.md before packaging")
    links = re.findall(re.escape(REPOSITORY) + r"/(?:releases/download|blob)/([^/\s]+)", body)
    if any(link != tag for link in links):
        raise ValueError(f"Use {tag} in the latest CHANGELOG.md links")
    if any(entry.split(" ", 1)[0] == tag for entry in sections[1:]):
        raise ValueError(f"Duplicate CHANGELOG.md heading for {tag}")
    return tag


def bump():
    original = metadata()
    tag = check_version(original)
    prefix, patch = tag.rsplit(".", 1)
    next_tag = f"{prefix}.{int(patch) + 1}"
    intro, history = re.split(r"(?=^## )", original["CHANGELOG.md"], maxsplit=1, flags=re.MULTILINE)
    readme = original["README.md"].replace(f"# RIVPN · {tag}", f"# RIVPN · {next_tag}", 1)
    updated = {
        "VERSION": next_tag[1:] + "\n",
        "install.sh": re.sub(r"^release=.*$", f"release={next_tag}", original["install.sh"], flags=re.MULTILINE),
        "README.md": readme.replace(DOWNLOAD + tag, DOWNLOAD + next_tag),
        "CHANGELOG.md": f"{intro}## {next_tag} · {date.today()}\n\n{PLACEHOLDER}\n\n{history}",
    }

    # Stage all four first. Keep the originals for recovery if a replacement fails.
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        staged = Path(temp)
        for name, text in updated.items():
            (staged / name).write_text(text, encoding="utf-8")
            (staged / name).chmod(stat.S_IMODE((ROOT / name).stat().st_mode))
        changed = []
        try:
            for name in updated:
                target = ROOT / name
                if target.read_text(encoding="utf-8") != original[name]:
                    raise ValueError(f"{name} changed during bump")
                (staged / name).replace(target)
                changed.append(name)
        except (OSError, ValueError, KeyboardInterrupt):
            for name in changed:
                (ROOT / name).write_text(original[name], encoding="utf-8")
            raise
    print(f"{tag} → {next_tag}. Complete CHANGELOG.md, then review git diff.")


def release_files():
    from deploy import PROGRAM

    files = [
        *PROGRAM, ".gitignore", ".github/workflows/ci.yml", "README.md", "CHANGELOG.md",
        "docs/dashboard.jpg", "docs/releasing.md", "scripts/release.py", "tests/dashboard.cjs",
        "tests/test_catalog.py", "tests/test_deploy.py", "tests/test_entry.py",
        "tests/test_proxy.py", "tests/test_quality.py", "tests/test_release.py", "tests/test_supervisor.py",
        "tests/test_web.py",
    ]
    for name in sorted(files):
        path = ROOT / name
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f"Missing or symlinked release file: {name}")
        data = path.read_bytes()
        mode = 0o755 if name.endswith(".sh") or data.startswith(b"#!") else 0o644
        yield name, data, mode


def add_member(archive, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    archive.addfile(info, io.BytesIO(data))


def build_installer(files):
    from deploy import PROGRAM

    payload = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=payload, mode="wb", mtime=0) as compressed,
        tarfile.open(mode="w", fileobj=compressed) as archive,
    ):
        for name, data, mode in files:
            if name in PROGRAM:
                add_member(archive, name, data, mode)
    data = payload.getvalue()
    script = DIST / "rivpn-install.sh"
    # Enclose the payload and execution in one function. A truncated pipe
    # cannot invoke the installer, even if the final base64 line was complete.
    script.write_text(f"""#!/usr/bin/env bash
# Generated by scripts/release.py from the RIVPN runtime files.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
install_rivpn() {{
  work=$(mktemp -d /tmp/rivpn-installer.XXXXXXXX)
  trap 'rm -rf "$work"' EXIT
  cd "$work"
  base64 -d > runtime.tar.gz <<'RIVPN_RUNTIME'
{base64.encodebytes(data).decode("ascii").rstrip()}
RIVPN_RUNTIME
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum runtime.tar.gz)
  else
    actual=$(shasum -a 256 runtime.tar.gz)
  fi
  [[ ${{actual%% *}} = {hashlib.sha256(data).hexdigest()} ]] || {{
    echo "Damaged installer. Download again." >&2
    exit 1
  }}
  tar -xzf runtime.tar.gz
  bash ./install.sh "$@"
}}
install_rivpn "$@"
""", encoding="utf-8")
    script.chmod(0o755)
    return script


def checked_tag():
    tag = check_version(metadata())
    if os.getenv("GITHUB_REF_TYPE") == "tag" and os.getenv("GITHUB_REF_NAME") != tag:
        raise ValueError("Git tag must match VERSION")
    return tag


def build():
    prefix = f"RIVPN-{checked_tag()}"
    DIST.mkdir(exist_ok=True)
    linux = DIST / f"{prefix}.tar.gz"
    windows = DIST / f"{prefix}.zip"
    files = list(release_files())
    installer = build_installer(files)
    with (
        zipfile.ZipFile(windows, "w") as archive,
        linux.open("wb") as file,
        gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as compressed,
        tarfile.open(mode="w", fileobj=compressed) as tar,
    ):
        for name, data, mode in files:
            member = prefix + "/" + name
            add_member(tar, member, data, mode)
            item = zipfile.ZipInfo(member)
            item.create_system = 3
            item.external_attr = (stat.S_IFREG | mode) << 16
            archive.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(windows) as archive, tarfile.open(linux) as tar:
        if archive.testzip() or archive.namelist() != tar.getnames():
            raise ValueError("Archive verification failed")
        for member in tar:
            if tar.extractfile(member).read() != archive.read(member.name):
                raise ValueError(f"Archive mismatch: {member.name}")
    sums = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                   for path in (linux, windows, installer))
    (DIST / "SHA256SUMS").write_text(sums, encoding="ascii")
    print(sums, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bump", action="store_true", help="Increment the patch version and start its changelog")
    mode.add_argument("--check", action="store_true", help="Verify release versions without writing files")
    args = parser.parse_args()
    try:
        if args.bump:
            bump()
        elif args.check:
            print(checked_tag())
        else:
            build()
    except (OSError, ValueError) as error:
        sys.exit(f"Release error: {error}")
