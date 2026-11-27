#!/usr/bin/env python3
"""Build, verify & stage the native /var/jb rootless jailbreak suite for NX789J iOS 26 (trial-114, Step 32).

Upstream reuse (superboyyy/hakios-arm64e-dada):
  - Absorbs userland/tools/mk-jb.sh, userland/tools/jb-preinstall.py, and rc.jobs.{jb,sileo,ssh,tweakinstall}.
  - Upgrades ElleKit to 1.2 (2026-07-31, iOS 26.5 SDK, universal arm64 + arm64e USR00 new ABI) and adds
    ldid + libplist3 for full on-device signing/CLI workflow with zero unmet dpkg dependencies.
  - Compiles userland/inject_tweaks_nx789j.c into a universal fat (arm64 + arm64e USR00) ad-hoc signed
    /redwood/lib/libredwood-tweaks.dylib so it loads cleanly in both arm64e Apple processes
    (SpringBoard, Preferences) and arm64 rootless apps (Sileo) with zero conflict against
    libredwood26.dylib, libredwood26_t112.dylib, or libredwood26_settings.dylib.
  - Decompresses .tar.zst natively via system libzstd.so.1 (ctypes) with automatic CLI fallback,
    requiring no external zstd binary.

Storage & persistence design:
  - Read-only /jb tree (~120 MiB raw, ~55-70 MiB APFS-z) + /Applications/Sileo.app + /bin/{chmod,cp,mkdir,mv,rm}
    live inside system-zh.apfs (0 B bulk impact on vendor_boot.img ramdisk; system-zh.apfs stays < 5.8 GiB).
  - Ramdisk (/redwood) carries only fat libredwood-tweaks.dylib (~15 KiB zlib), two LaunchDaemon plists
    (com.redwood.jb.plist, com.redwood.sshd.plist, < 2 KiB total), and one +66 B inject.conf group.
  - At every boot, init grafts /jb -> /private/var/jb (symlinks for read-only usr/bin/sbin/Applications,
    writable copies for Library/etc/var/tmp) and builds /var/jb/etc/pwd.db.
  - Paired with the minimal var_store.c delta filter (documented in docs/jailbreak_t114.md), user-installed
    packages, tweaks, repos, and device-unique SSH host keys persist across cold reboots while skipping
    volatile apt caches and read-only /jb/* skeleton symlinks (~1.5 MiB baseline delta, < 30 ms save cost).

Provides reusable integration helpers for @integrator:
  - stage_jb_into_sysroot(sysroot, jb_root)
  - stage_jb_into_ramdisk(stage_root, tweaks_dylib, authorized_keys=None)
  - build_inject_conf_with_jb(existing_conf)
  - render_jb_launch_daemons()
  - JB_SPOT_CHECK_PATHS
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import io
import json
import lzma
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
BASE = Path("/root/hakios-nx789j")
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
DEFAULT_CACHE_DIR = BASE / "tmp_test/jb_dl"
DEFAULT_STAGE_DIR = BASE / "tmp_test/jb_t114_stage"
DEFAULT_TWEAKS_SRC = REPO_ROOT / "userland/inject_tweaks_nx789j.c"
DEFAULT_TWEAKS_OUT = BASE / "tmp_test/libredwood-tweaks.dylib"

PROCURSUS_MIRROR = "https://apt.procurs.us"
PROCURSUS_SUITE = "1800"
BOOTSTRAP_FILENAME = "bootstrap-iphoneos-arm64.tar.zst"
BOOTSTRAP_URL = f"{PROCURSUS_MIRROR}/bootstraps/{PROCURSUS_SUITE}/{BOOTSTRAP_FILENAME}"
PACKAGES_URL = f"{PROCURSUS_MIRROR}/dists/iphoneos-arm64-rootless/{PROCURSUS_SUITE}/main/binary-iphoneos-arm64/Packages"

SILEO_VERSION = "2.5.1"
SILEO_DEB = f"org.coolstar.sileo_{SILEO_VERSION}_iphoneos-arm64.deb"
SILEO_URL = f"{PROCURSUS_MIRROR}/pool/main/iphoneos-arm64-rootless/{PROCURSUS_SUITE}/sileo/{SILEO_DEB}"

ELLEKIT_MIRROR = "https://ellekit.space"
ELLEKIT_VERSION = "1.2"
ELLEKIT_DEB = f"ellekit_{ELLEKIT_VERSION}_iphoneos-arm64.deb"
ELLEKIT_URL = f"{ELLEKIT_MIRROR}/pool/{ELLEKIT_DEB}"

# Preinstalled upgrades & essential packages (verified 0 unmet dependencies against Procursus 1800)
PREINSTALL_PACKAGES = (
    "debianutils",
    "launchctl",
    "preferenceloader",
    "openssh-server",
    "openssh-client",
    "openssh-sftp-server",
    "libssl3",
    "libmd0",
    "libplist3",
    "ldid",
)

# Bootstrap packages meaningless on custom XNU that break apt resolution (missing libkrw0-plugin)
REMOVED_BOOTSTRAP_PACKAGES = ("shshd", "libkrw0", "libdimentio0")

# Programs Sileo's giveMeRoot invokes from /bin (iOS rootfs only ships df and ps in /bin)
SILEO_BIN_LINKS = ("chmod", "cp", "mkdir", "mv", "rm")

# Extra inject.conf group appended without touching libredwood26 / t112 / settings
JB_INJECT_GROUP = "/redwood/lib/libredwood-tweaks.dylib SpringBoard Preferences Sileo"
MAX_INJECT_CONF_BYTES = 2000
MAX_TWEAKS_DYLIB_ZLIB_BYTES = 24576  # Fat universal (arm64 + arm64e) generous cap (< 24 KiB)

# Spot-check paths inside system-zh.apfs for build_system_zh_t93.py Step [5/5]
JB_SPOT_CHECK_PATHS = (
    "/jb/prep.sh",
    "/jb/usr/bin/dpkg",
    "/jb/usr/bin/apt-get",
    "/jb/usr/bin/bash",
    "/jb/usr/bin/ldid",
    "/jb/usr/bin/uicache",
    "/jb/usr/sbin/sshd",
    "/jb/usr/sbin/pwd_mkdb",
    "/jb/usr/libexec/firmware",
    "/jb/usr/libexec/nx789j-sshd-start",
    "/jb/usr/lib/libellekit.dylib",
    "/jb/usr/lib/libsubstrate.dylib",
    "/jb/usr/lib/libhooker.dylib",
    "/jb/usr/lib/TweakInject/PreferenceLoader.dylib",
    "/jb/usr/lib/TweakInject/PreferenceLoader.plist",
    "/jb/etc/apt/sources.list.d/procursus.sources",
    "/jb/etc/apt/sources.list.d/ellekit.sources",
    "/jb/etc/apt/apt.conf.d/10redwood.conf",
    "/jb/etc/ssh/sshd_config_nx789j",
    "/jb/etc/profile.d/10-nx789j-path.sh",
    "/jb/Library/dpkg/status",
    "/Applications/Sileo.app/Sileo",
    "/Applications/Sileo.app/giveMeRoot",
    "/bin/mv",
    "/bin/cp",
    "/bin/rm",
    "/bin/mkdir",
    "/bin/chmod",
)

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


# ---- Native zstd decompression (ctypes libzstd.so.1 with CLI fallback) ----

class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


def _load_libzstd():
    for cand in ("libzstd.so.1", ctypes.util.find_library("zstd"), "/lib/x86_64-linux-gnu/libzstd.so.1"):
        if not cand:
            continue
        try:
            lib = ctypes.CDLL(cand)
            lib.ZSTD_createDStream.restype = ctypes.c_void_p
            lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_initDStream.restype = ctypes.c_size_t
            lib.ZSTD_decompressStream.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_ZstdOutBuffer),
                ctypes.POINTER(_ZstdInBuffer),
            ]
            lib.ZSTD_decompressStream.restype = ctypes.c_size_t
            lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
            lib.ZSTD_getErrorName.restype = ctypes.c_char_p
            return lib
        except OSError:
            continue
    return None


def zstd_decompress_bytes(data: bytes) -> bytes:
    lib = _load_libzstd()
    if lib is not None:
        dstream = lib.ZSTD_createDStream()
        if not dstream:
            raise RuntimeError("ZSTD_createDStream failed")
        try:
            rc = lib.ZSTD_initDStream(dstream)
            if lib.ZSTD_isError(rc):
                raise RuntimeError(lib.ZSTD_getErrorName(rc).decode("utf-8", "replace"))
            in_buf = ctypes.create_string_buffer(data, len(data))
            ib = _ZstdInBuffer(ctypes.addressof(in_buf), len(data), 0)
            out_chunk = ctypes.create_string_buffer(1 << 20)
            pieces = []
            while ib.pos < ib.size:
                ob = _ZstdOutBuffer(ctypes.addressof(out_chunk), len(out_chunk), 0)
                rc = lib.ZSTD_decompressStream(dstream, ctypes.byref(ob), ctypes.byref(ib))
                if lib.ZSTD_isError(rc):
                    raise RuntimeError(lib.ZSTD_getErrorName(rc).decode("utf-8", "replace"))
                if ob.pos > 0:
                    pieces.append(out_chunk.raw[:ob.pos])
                if rc == 0 and ib.pos >= ib.size:
                    break
            return b"".join(pieces)
        finally:
            lib.ZSTD_freeDStream(dstream)
    zstd_cli = shutil.which("zstd")
    if zstd_cli:
        return subprocess.run([zstd_cli, "-dc"], input=data, capture_output=True, check=True).stdout
    raise RuntimeError("Neither libzstd.so.1 nor zstd CLI is available to decompress .zst data")


def zstd_decompress_file(src: Path, dst: Path) -> None:
    lib = _load_libzstd()
    if lib is not None:
        dstream = lib.ZSTD_createDStream()
        if not dstream:
            raise RuntimeError("ZSTD_createDStream failed")
        try:
            rc = lib.ZSTD_initDStream(dstream)
            if lib.ZSTD_isError(rc):
                raise RuntimeError(lib.ZSTD_getErrorName(rc).decode("utf-8", "replace"))
            out_chunk = ctypes.create_string_buffer(1 << 20)
            with src.open("rb") as fin, dst.open("wb") as fout:
                while True:
                    chunk = fin.read(1 << 18)
                    if not chunk:
                        break
                    in_buf = ctypes.create_string_buffer(chunk, len(chunk))
                    ib = _ZstdInBuffer(ctypes.addressof(in_buf), len(chunk), 0)
                    while ib.pos < ib.size:
                        ob = _ZstdOutBuffer(ctypes.addressof(out_chunk), len(out_chunk), 0)
                        rc = lib.ZSTD_decompressStream(dstream, ctypes.byref(ob), ctypes.byref(ib))
                        if lib.ZSTD_isError(rc):
                            raise RuntimeError(lib.ZSTD_getErrorName(rc).decode("utf-8", "replace"))
                        if ob.pos > 0:
                            fout.write(out_chunk.raw[:ob.pos])
            return
        finally:
            lib.ZSTD_freeDStream(dstream)
    zstd_cli = shutil.which("zstd")
    if zstd_cli:
        with dst.open("wb") as fout:
            subprocess.run([zstd_cli, "-dc", str(src)], stdout=fout, check=True)
        return
    raise RuntimeError("Neither libzstd.so.1 nor zstd CLI is available")


# ---- Debian version comparison & dpkg database helpers (from superboyyy/jb-preinstall.py) ----

def version_parts(version: str) -> Tuple[int, str, str]:
    epoch, _, rest = version.partition(":") if ":" in version else ("0", "", version)
    if not rest:
        epoch, rest = "0", version
    upstream, _, revision = rest.rpartition("-")
    if not upstream:
        upstream, revision = rest, ""
    return int(epoch or 0), upstream, revision


def compare_part(a: str, b: str) -> int:
    def order(c: str) -> int:
        if c == "~":
            return -1
        if c.isalpha():
            return ord(c)
        return ord(c) + 256

    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            y = order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if x != y:
                return -1 if x < y else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        first, second = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        x = int(a[first:i] or 0)
        y = int(b[second:j] or 0)
        if x != y:
            return -1 if x < y else 1
    return 0


def version_newer(a: str, b: str) -> bool:
    ea, ua, ra = version_parts(a)
    eb, ub, rb = version_parts(b)
    if ea != eb:
        return ea > eb
    for x, y in ((ua, ub), (ra, rb)):
        c = compare_part(x, y)
        if c:
            return c > 0
    return False


def parse_stanzas(text: str) -> List[str]:
    return [blk.strip("\n") for blk in text.split("\n\n") if blk.strip()]


def stanza_field(stanza: str, name: str) -> Optional[str]:
    m = re.search(rf"(?m)^{re.escape(name)}:\s*(.*)$", stanza)
    return m.group(1).strip() if m else None


def normalize_dpkg_status_text(status_text: str) -> str:
    """Ensure every Package stanza is separated by a blank line and EOF ends with '\\n\\n'.

    /var/jb/usr/libexec/firmware appends virtual gsc.*/firmware stanzas directly to
    /var/jb/Library/dpkg/status without inserting a leading blank line; ending with '\\n\\n'
    prevents gluing the first appended 'Package:' line onto the last installed stanza,
    and splitting glued 'Package:' lines auto-heals any already-corrupted status file.
    """
    out_lines: List[str] = []
    prev_nonempty = False
    for raw_line in status_text.replace("\r\n", "\n").split("\n"):
        if raw_line == "":
            if prev_nonempty:
                out_lines.append("")
                prev_nonempty = False
            continue
        if raw_line.startswith("Package:") and prev_nonempty:
            out_lines.append("")
        out_lines.append(raw_line)
        prev_nonempty = True
    if not out_lines:
        return ""
    if prev_nonempty:
        out_lines.append("")
    return "\n".join(out_lines) + "\n"


def strip_firmware_depends_text(status_text: str) -> Tuple[str, int]:
    """Remove virtual 'firmware' dependencies from dpkg/status (fixes Sileo sileolists error)."""
    stanzas = parse_stanzas(normalize_dpkg_status_text(status_text))
    changed = 0
    out_stanzas = []
    for stanza in stanzas:
        lines = stanza.split("\n")
        new_lines = []
        for line in lines:
            if not line.startswith("Depends: "):
                new_lines.append(line)
                continue
            raw_groups = [g.strip() for g in line[len("Depends: "):].split(",")]
            kept = []
            for grp in raw_groups:
                if not grp:
                    continue
                first_alt = grp.split("|")[0].strip()
                if re.match(r"^firmware(?:\s*\(|$)", first_alt):
                    continue
                kept.append(grp)
            if len(kept) != len([g for g in raw_groups if g]):
                changed += 1
            if kept:
                new_lines.append("Depends: " + ", ".join(kept))
        out_stanzas.append("\n".join(new_lines))
    return normalize_dpkg_status_text("\n\n".join(out_stanzas)), changed


def check_dpkg_dependency_closure(status_text: str) -> List[Tuple[str, str]]:
    """Verify every installed package's Depends is satisfied within status (or virtual firmware/sh)."""
    stanzas = parse_stanzas(status_text)
    have = {"firmware", "sh"}
    for s in stanzas:
        pkg = stanza_field(s, "Package")
        if pkg:
            have.add(pkg)
        prov = stanza_field(s, "Provides") or ""
        for item in prov.split(","):
            tok = item.strip().split()[0] if item.strip() else ""
            if tok:
                have.add(tok)
    unmet: List[Tuple[str, str]] = []
    for s in stanzas:
        pkg = stanza_field(s, "Package") or "?"
        deps = stanza_field(s, "Depends") or ""
        for grp in deps.split(","):
            grp = grp.strip()
            if not grp:
                continue
            alts = [a.strip().split()[0] for a in grp.split("|") if a.strip()]
            if not any(a in have for a in alts):
                unmet.append((pkg, grp))
    return unmet


# ---- Archive & download utilities ----

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_cached(url: str, dst: Path, offline: bool = False) -> Path:
    if dst.is_file() and dst.stat().st_size > 0:
        return dst
    if offline:
        raise FileNotFoundError(f"Offline mode: missing cached file {dst} (url={url})")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / (dst.name + ".part")
    print(f"  [fetch] {url} -> {dst.name}", flush=True)
    subprocess.run(
        ["curl", "-fSL", "--connect-timeout", "20", "--max-time", "180", "-o", str(tmp), url],
        check=True,
    )
    tmp.replace(dst)
    return dst


def _extract_deb_member_bytes(deb_path: Path, prefix: str) -> Tuple[str, bytes]:
    listing = subprocess.run(["ar", "t", str(deb_path)], env=BUILD_ENV, capture_output=True, text=True, check=True)
    member = next((ln.strip() for ln in listing.stdout.splitlines() if ln.strip().startswith(prefix)), None)
    if member is None:
        raise RuntimeError(f"Missing {prefix}* member in {deb_path}")
    raw = subprocess.run(["ar", "p", str(deb_path), member], env=BUILD_ENV, capture_output=True, check=True).stdout
    if not raw:
        raise RuntimeError(f"Empty member {member} in {deb_path}")
    if member.endswith(".zst"):
        return member[:-4], zstd_decompress_bytes(raw)
    if member.endswith(".lzma"):
        return member[:-5], lzma.decompress(raw, format=lzma.FORMAT_ALONE)
    return member, raw


def extract_deb_into_prefix(deb_path: Path, prefix_root: Path) -> Tuple[str, List[str], Dict[str, bytes]]:
    """Extract a rootless .deb strictly under prefix_root/var/jb, returning (control_text, installed_paths, control_files)."""
    _, ctrl_bytes = _extract_deb_member_bytes(deb_path, "control.tar")
    control_text = ""
    control_files: Dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(ctrl_bytes), mode="r:*") as ctf:
        for m in ctf.getmembers():
            if not m.isfile():
                continue
            cname = Path(m.name).name
            fobj = ctf.extractfile(m)
            if fobj is None:
                continue
            raw = fobj.read()
            control_files[cname] = raw
            if cname == "control":
                control_text = raw.decode("utf-8", "replace")

    _, data_bytes = _extract_deb_member_bytes(deb_path, "data.tar")
    installed_paths: List[str] = []
    legacy_dyn_prefix = "var/jb/Library/MobileSubstrate/DynamicLibraries"
    modern_dyn_prefix = "var/jb/usr/lib/TweakInject"
    with tarfile.open(fileobj=io.BytesIO(data_bytes), mode="r:*") as dtf:
        for m in dtf.getmembers():
            rel = os.path.normpath(m.name.lstrip("./"))
            if rel in (".", "", "var", "var/jb"):
                continue
            parts = rel.split("/")
            if not rel.startswith("var/jb/") or ".." in parts:
                continue
            # Preserve ElleKit's DynamicLibraries -> /var/jb/usr/lib/TweakInject symlink:
            # route legacy substrate packages (dir/file entries, never ElleKit's own symlink) directly
            # into var/jb/usr/lib/TweakInject.
            if not m.issym():
                if rel == legacy_dyn_prefix:
                    rel = modern_dyn_prefix
                elif rel.startswith(legacy_dyn_prefix + "/"):
                    rel = modern_dyn_prefix + rel[len(legacy_dyn_prefix):]
            target = prefix_root / rel
            if m.isdir():
                if target.is_symlink():
                    # Target is an absolute prefix symlink (e.g. -> /var/jb/...); keep symlink intact.
                    continue
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, m.mode & 0o7777)
                installed_paths.append("/" + rel)
                continue
            if target.parent.is_symlink():
                # Follow absolute /var/jb/... symlink inside prefix_root
                lk = os.readlink(target.parent)
                if lk.startswith("/var/jb/"):
                    target = prefix_root / lk.lstrip("/") / target.name
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink() or target.is_file():
                target.unlink()
            elif target.is_dir() and m.issym():
                shutil.rmtree(target)
            if m.issym():
                os.symlink(m.linkname, target)
            elif m.islnk():
                link_rel = os.path.normpath(m.linkname.lstrip("./"))
                if link_rel.startswith(legacy_dyn_prefix + "/"):
                    link_rel = modern_dyn_prefix + link_rel[len(legacy_dyn_prefix):]
                src_lnk = prefix_root / link_rel
                if src_lnk.exists():
                    os.link(src_lnk, target)
                else:
                    os.symlink("/" + link_rel, target)
            elif m.isfile():
                fobj = dtf.extractfile(m)
                if fobj is not None:
                    with target.open("wb") as out:
                        shutil.copyfileobj(fobj, out)
                    os.chmod(target, m.mode & 0o7777)
            installed_paths.append("/" + rel)
    return control_text, installed_paths, control_files


def _update_dpkg_status_stanza(status_text: str, pkg_name: str, new_stanza: str) -> str:
    stanzas = parse_stanzas(normalize_dpkg_status_text(status_text))
    replaced = False
    out = []
    clean_new = new_stanza.strip("\n")
    for s in stanzas:
        if stanza_field(s, "Package") == pkg_name:
            out.append(clean_new)
            replaced = True
        else:
            out.append(s)
    if not replaced:
        out.append(clean_new)
    return normalize_dpkg_status_text("\n\n".join(out))


def _write_dpkg_info(jb_dir: Path, pkg_name: str, installed_paths: List[str], control_files: Dict[str, bytes]) -> None:
    info_dir = jb_dir / "Library/dpkg/info"
    info_dir.mkdir(parents=True, exist_ok=True)
    if installed_paths:
        list_lines = sorted(set(installed_paths))
        (info_dir / f"{pkg_name}.list").write_text("\n".join(list_lines) + "\n", encoding="utf-8", newline="\n")
    for cname, raw in control_files.items():
        if cname == "control":
            continue
        dst = info_dir / f"{pkg_name}.{cname}"
        dst.write_bytes(raw)
        if cname in ("preinst", "postinst", "prerm", "postrm"):
            os.chmod(dst, 0o755)
        else:
            os.chmod(dst, 0o644)


# ---- Configuration & script generators (pure LF) ----

def render_jb_boot_sh() -> str:
    """Return ramdisk /redwood/bin/jb-boot.sh (pure POSIX dash, zero awk, fast SIGTERM exit).

    Runs via LaunchDaemons/com.redwood.jb.plist without requiring a system-zh.apfs rebuild:
      1. Self-heals /var/jb/Library/dpkg/status (splits glued Package: stanzas & ensures trailing
         blank line before and after /var/jb/usr/libexec/firmware).
      2. Refreshes pwd_mkdb, runtime dirs (including /private/var/mobile/tmp for Sileo downloads),
         and bootstrap postinst scripts; marks /var/jb/var/run/.prep_done immediately.
      3. Synchronously registers /Applications/Sileo.app (and any /var/jb/Applications/*.app) with
         LaunchServices via uicache -p (with bounded interruptible retries and -a fallback), avoiding
         launchd killing background subshells while guaranteeing < 10 ms exit on SIGTERM.
    """
    return """#!/var/jb/bin/sh
# NX789J iOS 26 /var/jb per-boot entrypoint (trial-114-v3, pure POSIX dash — no awk required).
# Invoked by LaunchDaemons/com.redwood.jb.plist from /redwood/bin/jb-boot.sh.
JB_ROOT="${JB_BOOT_ROOT:-/var/jb}"
APPS_ROOT="${JB_BOOT_APPS:-/Applications}"
MOBILE_TMP="${JB_BOOT_MOBILE_TMP:-/private/var/mobile/tmp}"
RETRY_SECS="${JB_BOOT_RETRY_SECS:-3}"

export PATH="$JB_ROOT/usr/local/sbin:$JB_ROOT/usr/local/bin:$JB_ROOT/usr/sbin:$JB_ROOT/usr/bin:$JB_ROOT/sbin:$JB_ROOT/bin:/usr/sbin:/usr/bin:/sbin:/bin"

spid=""
on_term() {
    if [ -n "$spid" ]; then
        kill "$spid" 2>/dev/null || true
    fi
    exit 0
}
trap on_term TERM INT

sleep_interruptible() {
    sec="$1"
    if [ "$sec" = "0" ]; then
        return 0
    fi
    sleep "$sec" &
    spid=$!
    wait "$spid" 2>/dev/null || true
    spid=""
}

# Pure POSIX dash self-healer for dpkg/status (Procursus 1800 ships no awk):
# - Splits any 'Package:' line glued directly onto the previous stanza (e.g. trial-114-v2 line 1069-1070)
# - Guarantees a trailing blank line so usr/libexec/firmware appends cleanly
# - Atomic mv -f breaks any read-only graft symlink safely and is 100% idempotent.
fix_dpkg_status() {
    st="$JB_ROOT/Library/dpkg/status"
    [ -f "$st" ] || return 0
    tmp="$JB_ROOT/Library/dpkg/.status.jbboot.tmp"
    prev_nonempty=0
    if {
        while IFS= read -r line || [ -n "$line" ]; do
            case "$line" in
                "")
                    if [ "$prev_nonempty" = "1" ]; then
                        printf '\\n'
                        prev_nonempty=0
                    fi
                    ;;
                Package:*)
                    if [ "$prev_nonempty" = "1" ]; then
                        printf '\\n'
                    fi
                    printf '%s\\n' "$line"
                    prev_nonempty=1
                    ;;
                *)
                    printf '%s\\n' "$line"
                    prev_nonempty=1
                    ;;
            esac
        done
        if [ "$prev_nonempty" = "1" ]; then
            printf '\\n'
        fi
    } < "$st" > "$tmp" && [ -s "$tmp" ]; then
        chmod 644 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$st"
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

# 1. Heal dpkg/status before AND after virtual 'firmware' package refresh.
fix_dpkg_status
if [ -x "$JB_ROOT/usr/libexec/firmware" ]; then
    "$JB_ROOT/usr/libexec/firmware" >/dev/null 2>&1 || true
fi
fix_dpkg_status

# 2. Ensure libiosexec user database (pwd.db & spwd.db) is present and current.
if [ -x "$JB_ROOT/usr/sbin/pwd_mkdb" ] && [ -f "$JB_ROOT/etc/master.passwd" ]; then
    if [ ! -f "$JB_ROOT/etc/spwd.db" ] || [ "$JB_ROOT/etc/master.passwd" -nt "$JB_ROOT/etc/spwd.db" ]; then
        "$JB_ROOT/usr/sbin/pwd_mkdb" -p "$JB_ROOT/etc/master.passwd" >/dev/null 2>&1 || true
    fi
fi

# 3. Ensure writable runtime directories (including /private/var/mobile/tmp for Sileo downloads).
mkdir -p "$JB_ROOT/var/run" "$JB_ROOT/var/log" "$JB_ROOT/var/empty" "$JB_ROOT/var/root/.ssh" \
         "$JB_ROOT/var/mobile/Library/Caches" "$JB_ROOT/var/mobile/Library/Preferences" \
         "$JB_ROOT/var/mobile/Documents" "$JB_ROOT/var/lib/apt/sileolists/partial" \
         "$JB_ROOT/var/cache/apt/archives/partial" "$JB_ROOT/tmp" "$MOBILE_TMP"
chmod 755 "$JB_ROOT/var/empty" "$JB_ROOT/var/run" "$JB_ROOT/var/log" 2>/dev/null || true
chmod 700 "$JB_ROOT/var/root/.ssh" "$MOBILE_TMP" 2>/dev/null || true
chmod 1777 "$JB_ROOT/tmp" 2>/dev/null || true
chown 501:501 "$MOBILE_TMP" >/dev/null 2>&1 || true
chown -R 501:501 "$JB_ROOT/var/mobile" "$JB_ROOT/var/lib/apt/sileolists" >/dev/null 2>&1 || true

# 4. Run essential bootstrap postinst scripts once per boot (shells, apt state).
for package in debianutils apt dash bash zsh vi; do
    if [ -x "$JB_ROOT/Library/dpkg/info/$package.postinst" ]; then
        "$JB_ROOT/Library/dpkg/info/$package.postinst" configure 99999 >/dev/null 2>&1 || true
    fi
done

echo "ok" > "$JB_ROOT/var/run/.prep_done"
echo "[jb-boot] $JB_ROOT ready (dpkg/apt/TweakInject)"

# 5. Register Sileo.app (and any other /var/jb/Applications/*.app) in LaunchServices once lsd is ready.
#    Synchronous inside com.redwood.jb (no orphaned '&' subshell killed by launchd on exit),
#    using interruptible sleeps so SIGTERM during shutdown still terminates in < 10 ms.
uicache_has_bundle() {
    want_bid="$1"
    list_out="$("$JB_ROOT/usr/bin/uicache" -l 2>/dev/null || true)"
    case "$list_out" in
        *"$want_bid"*) return 0 ;;
    esac
    return 1
}

uicache_lists_system_apps() {
    list_out="$("$JB_ROOT/usr/bin/uicache" -l 2>/dev/null || true)"
    case "$list_out" in
        *com.apple.*) return 0 ;;
    esac
    return 1
}

register_app_bundle() {
    app_path="$1"
    alt_path="$2"
    want_bid="$3"
    app_name="${app_path##*/}"

    if [ -n "$want_bid" ] && uicache_has_bundle "$want_bid"; then
        echo "[jb-boot] $app_name ($want_bid) already registered in lsd"
        return 0
    fi

    for try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24; do
        for cand in "$app_path" ${alt_path:+"$alt_path"}; do
            [ -d "$cand" ] || continue
            out="$("$JB_ROOT/usr/bin/uicache" -p "$cand" 2>&1)"
            rc=$?
            case "$rc:$out" in
                0:*Error*|0:*Unable*|0:*Failed*)
                    if [ "$try" = "1" ] || [ "$try" = "10" ] || [ "$try" = "24" ]; then
                        echo "[jb-boot] uicache -p $cand (try $try, rc=$rc): $out"
                    fi
                    ;;
                0:*)
                    if [ -z "$want_bid" ] || uicache_has_bundle "$want_bid" || ! uicache_lists_system_apps; then
                        echo "[jb-boot] registered $app_name from $cand (try $try)"
                        return 0
                    fi
                    if [ "$try" = "1" ] || [ "$try" = "10" ] || [ "$try" = "24" ]; then
                        echo "[jb-boot] uicache -p $cand rc=0 but $want_bid not yet in uicache -l (try $try)"
                    fi
                    ;;
                *)
                    if [ "$try" = "1" ] || [ "$try" = "10" ] || [ "$try" = "24" ]; then
                        echo "[jb-boot] uicache -p $cand failed (try $try, rc=$rc): $out"
                    fi
                    ;;
            esac
        done

        # Fallback: ask LaunchServices to rescan system /Applications if -p did not take effect.
        if [ -n "$want_bid" ] && { [ "$try" = "10" ] || [ "$try" = "18" ]; }; then
            "$JB_ROOT/usr/bin/uicache" -a >/dev/null 2>&1 || true
            if uicache_has_bundle "$want_bid"; then
                echo "[jb-boot] registered $app_name via uicache -a fallback (try $try)"
                return 0
            fi
        fi

        sleep_interruptible "$RETRY_SECS"
    done
    echo "[jb-boot] WARN: could not register $app_name after 24 tries"
    return 1
}

if [ -x "$JB_ROOT/usr/bin/uicache" ]; then
    sileo_primary=""
    sileo_alt=""
    if [ -d "$APPS_ROOT/Sileo.app" ]; then
        sileo_primary="$APPS_ROOT/Sileo.app"
    fi
    if [ -d "$JB_ROOT/Applications/Sileo.app" ]; then
        if [ -z "$sileo_primary" ]; then
            sileo_primary="$JB_ROOT/Applications/Sileo.app"
            if [ -x "$JB_ROOT/usr/bin/readlink" ]; then
                sileo_real="$("$JB_ROOT/usr/bin/readlink" "$JB_ROOT/Applications/Sileo.app/Info.plist" 2>/dev/null || true)"
                sileo_real="${sileo_real%/Info.plist}"
                [ -n "$sileo_real" ] && [ -d "$sileo_real" ] && sileo_alt="$sileo_real"
            fi
        fi
    fi
    if [ -n "$sileo_primary" ]; then
        if register_app_bundle "$sileo_primary" "$sileo_alt" "org.coolstar.SileoStore"; then
            echo "ok" > "$JB_ROOT/var/run/.sileo_registered"
        fi
    fi

    for app in "$JB_ROOT/Applications/"*.app; do
        [ -d "$app" ] || continue
        base="${app##*/}"
        [ "$base" = "Sileo.app" ] && continue
        alt=""
        if [ -d "$APPS_ROOT/$base" ]; then
            register_app_bundle "$APPS_ROOT/$base" "$app" "" || true
        else
            if [ -x "$JB_ROOT/usr/bin/readlink" ]; then
                real="$("$JB_ROOT/usr/bin/readlink" "$app/Info.plist" 2>/dev/null || true)"
                real="${real%/Info.plist}"
                [ -n "$real" ] && [ -d "$real" ] && alt="$real"
            fi
            register_app_bundle "$app" "$alt" "" || true
        fi
    done
fi

exit 0
"""


def render_prep_sh() -> str:
    return render_jb_boot_sh()


def render_sshd_config() -> str:
    return """# NX789J iOS 26 OpenSSH daemon configuration (Step 32 / trial-114).
# Security-first defaults: public-key authentication only; no password or empty-password login.
# Local overrides (e.g. after setting a strong password via passwd) can be placed in
# /var/jb/etc/ssh/sshd_nx789j_local.conf.

Port 22
AddressFamily any
ListenAddress 0.0.0.0
ListenAddress ::

HostKey /var/jb/etc/ssh/ssh_host_ed25519_key

UsePAM no
UsePrivilegeSeparation no
UseDNS no

PubkeyAuthentication yes
AuthorizedKeysFile /var/root/.ssh/authorized_keys /var/jb/var/root/.ssh/authorized_keys .ssh/authorized_keys
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitEmptyPasswords no

StrictModes yes
MaxAuthTries 6
MaxSessions 10
LoginGraceTime 30
TCPKeepAlive yes
ClientAliveInterval 60
ClientAliveCountMax 3
PermitTTY yes
PrintMotd yes
PrintLastLog no

PidFile /var/jb/var/run/sshd.pid
Subsystem sftp /var/jb/usr/libexec/sftp-server
SetEnv PATH=/var/jb/usr/local/sbin:/var/jb/usr/local/bin:/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin

Include /var/jb/etc/ssh/sshd_nx789j_local.conf
"""


def render_sshd_local_conf() -> str:
    return """# Optional local OpenSSH overrides (persisted across reboots via var_store).
# To allow password login AFTER changing the default password with `/var/jb/usr/bin/passwd`:
#   PasswordAuthentication yes
"""


def render_sshd_start_sh() -> str:
    return """#!/var/jb/bin/sh
# NX789J OpenSSH launcher: ensures pwd.db and device-unique ed25519 host key exist,
# then execs sshd -D so launchd SIGTERM terminates sshd in < 10 ms during shutdown.
export PATH=/var/jb/usr/local/sbin:/var/jb/usr/local/bin:/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin

mkdir -p /var/jb/var/run /var/jb/var/empty /var/jb/etc/ssh /var/jb/var/root/.ssh /private/var/root/.ssh
chmod 755 /var/jb/var/run /var/jb/var/empty
chmod 700 /var/jb/var/root/.ssh /private/var/root/.ssh

if [ -x /var/jb/usr/sbin/pwd_mkdb ] && [ -f /var/jb/etc/master.passwd ]; then
    if [ ! -f /var/jb/etc/spwd.db ] || [ /var/jb/etc/master.passwd -nt /var/jb/etc/spwd.db ]; then
        /var/jb/usr/sbin/pwd_mkdb -p /var/jb/etc/master.passwd >/dev/null 2>&1 || true
    fi
fi

HOSTKEY=/var/jb/etc/ssh/ssh_host_ed25519_key
if [ ! -s "$HOSTKEY" ]; then
    rm -f "$HOSTKEY" "${HOSTKEY}.pub"
    /var/jb/usr/bin/ssh-keygen -q -t ed25519 -f "$HOSTKEY" -N "" -C "nx789j-ios26" </dev/null
    chmod 600 "$HOSTKEY"
    chmod 644 "${HOSTKEY}.pub"
    echo "[jb-sshd] generated device-unique ed25519 host key"
fi

exec /var/jb/usr/sbin/sshd -D -e -f /var/jb/etc/ssh/sshd_config_nx789j
"""


def render_profile_path_sh() -> str:
    return """# Put /var/jb rootless binaries ahead of minimal iOS /usr/bin and /bin.
export PATH="/var/jb/usr/local/sbin:/var/jb/usr/local/bin:/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export TMPDIR="/var/jb/tmp"
export TERM="${TERM:-xterm-256color}"
"""


def render_jb_launch_daemons() -> Dict[str, bytes]:
    """Return XML plists for com.redwood.jb.plist and com.redwood.sshd.plist (fast SIGTERM exit)."""
    jb_prep = {
        "Label": "com.redwood.jb",
        "ProgramArguments": ["/var/jb/bin/sh", "/redwood/bin/jb-boot.sh"],
        "RunAtLoad": True,
        "KeepAlive": False,
        "ExitTimeOut": 5,
        "EnablePressuredExit": False,
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
        "UserName": "root",
    }
    jb_sshd = {
        "Label": "com.redwood.sshd",
        "ProgramArguments": ["/var/jb/bin/sh", "/var/jb/usr/libexec/nx789j-sshd-start"],
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 5,
        "ExitTimeOut": 3,
        "EnablePressuredExit": False,
        "StandardOutPath": "/dev/console",
        "StandardErrorPath": "/dev/console",
        "UserName": "root",
    }
    return {
        "com.redwood.jb.plist": plistlib.dumps(jb_prep, fmt=plistlib.FMT_XML, sort_keys=True),
        "com.redwood.sshd.plist": plistlib.dumps(jb_sshd, fmt=plistlib.FMT_XML, sort_keys=True),
    }


def build_inject_conf_with_jb(existing_conf: str) -> str:
    """Append the libredwood-tweaks.dylib group idempotently without modifying prior groups."""
    txt = existing_conf.strip()
    if JB_INJECT_GROUP not in txt:
        txt = f"{txt} ; {JB_INJECT_GROUP}" if txt else JB_INJECT_GROUP
    out = txt + "\n"
    raw = out.encode("utf-8")
    if len(raw) >= MAX_INJECT_CONF_BYTES:
        raise ValueError(f"inject.conf exceeds safety limit ({len(raw)} >= {MAX_INJECT_CONF_BYTES} B)")
    return out


# ---- Fat universal (arm64 + arm64e USR00) compiler for libredwood-tweaks.dylib ----

def compile_tweaks_dylib(src_c: Path, out_dylib: Path) -> Dict[str, object]:
    """Compile & per-slice ad-hoc sign userland/inject_tweaks_nx789j.c into a fat (arm64 + arm64e) dylib."""
    assert src_c.is_file(), f"Missing tweaks source: {src_c}"
    assert IOS_SDK.is_dir(), f"Missing iPhoneOS SDK: {IOS_SDK}"
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="jb_tweaks_build_") as td:
        td_path = Path(td)
        slices = []
        for arch in ("arm64", "arm64e"):
            slice_out = td_path / f"libredwood-tweaks_{arch}.dylib"
            subprocess.run(
                [
                    "xnu-clang",
                    "-arch", arch,
                    "-isysroot", str(IOS_SDK),
                    "-miphoneos-version-min=17.0",
                    "-Os", "-fblocks", "-dynamiclib",
                    "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                    "-install_name", "/redwood/lib/libredwood-tweaks.dylib",
                    "-framework", "CoreFoundation",
                    "-lobjc",
                    "-o", str(slice_out),
                    str(src_c),
                ],
                env=BUILD_ENV,
                check=True,
            )
            # Host codesign operates on thin Mach-O slices; sign & verify each slice before lipo.
            subprocess.run(["codesign", "-f", "-s", "-", str(slice_out)], env=BUILD_ENV, check=True)
            subprocess.run(["codesign", "-v", str(slice_out)], env=BUILD_ENV, check=True)
            slices.append(slice_out)

        subprocess.run(
            ["lipo", "-create", str(slices[0]), str(slices[1]), "-output", str(out_dylib)],
            env=BUILD_ENV,
            check=True,
        )
        os.chmod(out_dylib, 0o755)

        # Verify both architectures & per-slice signatures and dependencies
        lipo_info = subprocess.run(["lipo", "-info", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout.strip()
        assert "arm64" in lipo_info and "arm64e" in lipo_info, f"Unexpected fat slices: {lipo_info}"
        otool_hv = subprocess.run(["otool", "-hv", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
        assert "USR00" in otool_hv, f"arm64e slice is not new ABI (USR00): {otool_hv}"

        allowed_deps = {
            "/redwood/lib/libredwood-tweaks.dylib",
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libSystem.B.dylib",
        }
        for arch in ("arm64", "arm64e"):
            thin = td_path / f"verify_{arch}.dylib"
            subprocess.run(["lipo", "-thin", arch, str(out_dylib), "-output", str(thin)], env=BUILD_ENV, check=True)
            subprocess.run(["codesign", "-v", str(thin)], env=BUILD_ENV, check=True)
            ol = subprocess.run(["otool", "-L", str(thin)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
            for line in ol.splitlines()[1:]:
                dep = line.strip().split(" ")[0]
                assert dep in allowed_deps, f"Unexpected dependency in {arch} slice: {dep}"

    raw_sz = out_dylib.stat().st_size
    zsz = len(zlib.compress(out_dylib.read_bytes(), 9))
    assert zsz < MAX_TWEAKS_DYLIB_ZLIB_BYTES, f"Compressed dylib too large: {zsz} >= {MAX_TWEAKS_DYLIB_ZLIB_BYTES}"
    sha = sha256_file(out_dylib)
    print(f"[build-tweaks] {out_dylib}: fat(arm64+arm64e) raw={raw_sz} B, zlib={zsz} B, sha256={sha}", flush=True)
    return {"path": str(out_dylib), "raw_bytes": raw_sz, "zlib_bytes": zsz, "sha256": sha, "lipo": lipo_info}


# ---- Full /var/jb rootless tree builder ----

def build_jb_tree(cache_dir: Path, stage_dir: Path, offline: bool = False) -> Dict[str, object]:
    """Download, assemble, sanitize & verify the complete Procursus + Sileo + ElleKit + OpenSSH /var/jb tree."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    root_dir = stage_dir / "root"
    jb_dir = root_dir / "var/jb"

    print("=== [1/6] Fetching/verifying cached upstream archives ===", flush=True)
    bootstrap_zst = fetch_cached(BOOTSTRAP_URL, cache_dir / "bootstrap-1800.tar.zst", offline=offline)
    packages_idx = fetch_cached(PACKAGES_URL, cache_dir / "Packages-1800", offline=offline)
    sileo_deb = fetch_cached(SILEO_URL, cache_dir / f"sileo-{SILEO_VERSION}.deb", offline=offline)
    ellekit_deb = fetch_cached(ELLEKIT_URL, cache_dir / f"ellekit-{ELLEKIT_VERSION}.deb", offline=offline)

    print("=== [2/6] Decompressing Procursus 1800 bootstrap & restoring set-ID bits ===", flush=True)
    bootstrap_tar = cache_dir / "bootstrap-1800.tar"
    if not bootstrap_tar.is_file() or bootstrap_tar.stat().st_mtime < bootstrap_zst.stat().st_mtime:
        zstd_decompress_file(bootstrap_zst, bootstrap_tar)

    if root_dir.exists():
        shutil.rmtree(root_dir)
    root_dir.mkdir(parents=True, exist_ok=True)

    setid_paths: List[Tuple[str, int]] = []
    with tarfile.open(bootstrap_tar, "r:") as tf:
        for m in tf.getmembers():
            rel = os.path.normpath(m.name.lstrip("./"))
            if rel in (".", ""):
                continue
            if ".." in rel.split("/"):
                raise RuntimeError(f"Unsafe tar path: {m.name}")
            if m.isfile() and (m.mode & (stat.S_ISUID | stat.S_ISGID)):
                setid_paths.append((rel, m.mode & 0o7777))
        tf.extractall(root_dir, filter="fully_trusted")

    assert jb_dir.is_dir(), f"Bootstrap missing var/jb directory: {jb_dir}"
    for rel, mode in setid_paths:
        fp = root_dir / rel
        if fp.is_file():
            os.chmod(fp, mode)
    print(f"  restored set-ID bits on {len(setid_paths)} bootstrap binaries", flush=True)

    status_path = jb_dir / "Library/dpkg/status"
    assert status_path.is_file(), f"Missing dpkg status: {status_path}"
    status_text = status_path.read_text(encoding="utf-8", errors="replace")

    print("=== [3/6] Installing Sileo 2.5.1 + ElleKit 1.2 ===", flush=True)
    sileo_ctrl, sileo_paths, sileo_cfiles = extract_deb_into_prefix(sileo_deb, root_dir)
    sileo_app = jb_dir / "Applications/Sileo.app"
    give_me_root = sileo_app / "giveMeRoot"
    assert sileo_app.is_dir() and give_me_root.is_file(), "Sileo.app/giveMeRoot missing after extract"
    os.chmod(give_me_root, 0o4755)
    sileo_stanza = "\n".join(ln for ln in sileo_ctrl.splitlines() if ln.strip()) + "\nStatus: install ok installed"
    status_text = _update_dpkg_status_stanza(status_text, "org.coolstar.sileo", sileo_stanza)
    _write_dpkg_info(jb_dir, "org.coolstar.sileo", sileo_paths, sileo_cfiles)

    ek_ctrl, ek_paths, ek_cfiles = extract_deb_into_prefix(ellekit_deb, root_dir)
    tweak_inject_dir = jb_dir / "usr/lib/TweakInject"
    tweak_inject_dir.mkdir(parents=True, exist_ok=True)
    ms_dir = jb_dir / "Library/MobileSubstrate"
    ms_dir.mkdir(parents=True, exist_ok=True)
    old_dyn = ms_dir / "DynamicLibraries"
    if old_dyn.is_symlink() or old_dyn.is_file():
        old_dyn.unlink()
    elif old_dyn.is_dir():
        shutil.rmtree(old_dyn)
    os.symlink("/var/jb/usr/lib/TweakInject", old_dyn)
    ek_stanza = "\n".join(ln for ln in ek_ctrl.splitlines() if ln.strip()) + "\nStatus: install ok installed"
    status_text = _update_dpkg_status_stanza(status_text, "ellekit", ek_stanza)
    _write_dpkg_info(jb_dir, "ellekit", ek_paths, ek_cfiles)

    print("=== [4/6] Preinstalling OpenSSH, ldid, libplist3, PreferenceLoader & upgrades ===", flush=True)
    index_text = packages_idx.read_text(encoding="utf-8", errors="replace")
    best: Dict[str, str] = {}
    want_set = set(PREINSTALL_PACKAGES)
    for stz in parse_stanzas(index_text):
        pkg = stanza_field(stz, "Package")
        if pkg in want_set:
            ver = stanza_field(stz, "Version") or "0"
            if pkg not in best or version_newer(ver, stanza_field(best[pkg], "Version") or "0"):
                best[pkg] = stz

    installed_vers = {
        stanza_field(s, "Package"): stanza_field(s, "Version") or "0"
        for s in parse_stanzas(status_text)
        if stanza_field(s, "Package")
    }
    preinstalled_log = []
    for pkg in PREINSTALL_PACKAGES:
        assert pkg in best, f"Preinstall package not found in Procursus {PROCURSUS_SUITE}: {pkg}"
        stz = best[pkg]
        ver = stanza_field(stz, "Version") or "0"
        have = installed_vers.get(pkg)
        if have is not None and not version_newer(ver, have):
            preinstalled_log.append(f"{pkg}={have} (kept)")
            continue
        filename = stanza_field(stz, "Filename")
        assert filename, f"Missing Filename for {pkg}"
        deb_file = fetch_cached(f"{PROCURSUS_MIRROR}/{filename}", cache_dir / Path(filename).name, offline=offline)
        _, p_paths, p_cfiles = extract_deb_into_prefix(deb_file, root_dir)
        entry = "\n".join(
            ln for ln in stz.splitlines()
            if not ln.startswith(("Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "SHA512:", "Description-md5:"))
        ) + "\nStatus: install ok installed"
        status_text = _update_dpkg_status_stanza(status_text, pkg, entry)
        _write_dpkg_info(jb_dir, pkg, p_paths, p_cfiles)
        preinstalled_log.append(f"{pkg}={ver}" + (f" (upgraded from {have})" if have else " (new)"))

    # Relocate any package files unpacked into legacy DynamicLibraries back into usr/lib/TweakInject
    if old_dyn.is_dir() and not old_dyn.is_symlink():
        tweak_inject_dir.mkdir(parents=True, exist_ok=True)
        for item in sorted(old_dyn.iterdir()):
            dst_item = tweak_inject_dir / item.name
            if dst_item.exists() or dst_item.is_symlink():
                dst_item.unlink()
            shutil.move(str(item), str(dst_item))
        old_dyn.rmdir()
        os.symlink("/var/jb/usr/lib/TweakInject", old_dyn)
    print("  preinstalled:", ", ".join(preinstalled_log), flush=True)

    print("=== [5/6] Sanitizing dpkg database & writing NX789J configs/scripts ===", flush=True)
    # Remove shshd / libkrw0 / libdimentio0 (unmet libkrw0-plugin would block apt)
    for bad_pkg in REMOVED_BOOTSTRAP_PACKAGES:
        list_fp = jb_dir / f"Library/dpkg/info/{bad_pkg}.list"
        if list_fp.is_file():
            for line in list_fp.read_text(encoding="utf-8", errors="replace").splitlines():
                rel = line.strip().lstrip("/")
                if rel.startswith("var/jb/"):
                    fp = root_dir / rel
                else:
                    fp = jb_dir / rel
                if fp.is_file() or fp.is_symlink():
                    fp.unlink()
        for info_f in (jb_dir / "Library/dpkg/info").glob(f"{bad_pkg}.*"):
            info_f.unlink()
        kept_stanzas = [s for s in parse_stanzas(status_text) if stanza_field(s, "Package") != bad_pkg]
        status_text = normalize_dpkg_status_text("\n\n".join(kept_stanzas))

    status_text, fw_stripped = strip_firmware_depends_text(status_text)
    assert status_text.endswith("\n\n"), "dpkg/status must end with a trailing blank line for usr/libexec/firmware"
    status_path.write_text(status_text, encoding="utf-8", newline="\n")
    unmet = check_dpkg_dependency_closure(status_text)
    assert not unmet, f"Unmet dpkg dependencies detected: {unmet[:10]}"
    print(f"  stripped 'firmware' depends from {fw_stripped} records; dpkg closure=0 unmet", flush=True)

    # APT sources & TLS CA store
    sources_dir = jb_dir / "etc/apt/sources.list.d"
    sources_dir.mkdir(parents=True, exist_ok=True)
    (sources_dir / "procursus.sources").write_text(
        f"Types: deb\nURIs: {PROCURSUS_MIRROR}\nSuites: iphoneos-arm64-rootless/{PROCURSUS_SUITE}\nComponents: main\n",
        encoding="utf-8",
        newline="\n",
    )
    (sources_dir / "ellekit.sources").write_text(
        f"Types: deb\nURIs: {ELLEKIT_MIRROR}/\nSuites: ./\nComponents:\n",
        encoding="utf-8",
        newline="\n",
    )
    apt_conf_dir = jb_dir / "etc/apt/apt.conf.d"
    apt_conf_dir.mkdir(parents=True, exist_ok=True)
    (apt_conf_dir / "10redwood.conf").write_text(
        'Acquire::https::CaInfo "/var/jb/etc/ssl/certs/cacert.pem";\n',
        encoding="utf-8",
        newline="\n",
    )

    # Shell PATH & OpenSSH NX789J configs
    profile_d = jb_dir / "etc/profile.d"
    profile_d.mkdir(parents=True, exist_ok=True)
    (profile_d / "10-nx789j-path.sh").write_text(render_profile_path_sh(), encoding="utf-8", newline="\n")

    ssh_dir = jb_dir / "etc/ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    (ssh_dir / "sshd_config_nx789j").write_text(render_sshd_config(), encoding="utf-8", newline="\n")
    (ssh_dir / "sshd_nx789j_local.conf").write_text(render_sshd_local_conf(), encoding="utf-8", newline="\n")
    os.chmod(ssh_dir / "sshd_config_nx789j", 0o644)
    os.chmod(ssh_dir / "sshd_nx789j_local.conf", 0o644)

    sshd_start = jb_dir / "usr/libexec/nx789j-sshd-start"
    sshd_start.parent.mkdir(parents=True, exist_ok=True)
    sshd_start.write_text(render_sshd_start_sh(), encoding="utf-8", newline="\n")
    os.chmod(sshd_start, 0o755)

    (jb_dir / "var/empty").mkdir(parents=True, exist_ok=True)
    os.chmod(jb_dir / "var/empty", 0o755)
    (jb_dir / "var/root/.ssh").mkdir(parents=True, exist_ok=True)
    os.chmod(jb_dir / "var/root/.ssh", 0o700)

    prep_sh = jb_dir / "prep.sh"
    prep_sh.write_text(render_prep_sh(), encoding="utf-8", newline="\n")
    os.chmod(prep_sh, 0o755)
    stale_prep = jb_dir / "prep_bootstrap.sh"
    if stale_prep.exists() or stale_prep.is_symlink():
        stale_prep.unlink()

    # Emit LaunchDaemons & ramdisk jb-boot.sh into stage_dir
    ld_out = stage_dir / "LaunchDaemons"
    ld_out.mkdir(parents=True, exist_ok=True)
    for name, raw in render_jb_launch_daemons().items():
        p = ld_out / name
        p.write_bytes(raw)
        os.chmod(p, 0o644)

    bin_out = stage_dir / "bin"
    bin_out.mkdir(parents=True, exist_ok=True)
    stage_boot_sh = bin_out / "jb-boot.sh"
    stage_boot_sh.write_text(render_jb_boot_sh(), encoding="utf-8", newline="\n")
    os.chmod(stage_boot_sh, 0o755)

    print("=== [6/6] Auditing staged /var/jb tree metrics ===", flush=True)
    total_bytes = 0
    graft_copy_bytes = 0
    file_cnt = dir_cnt = link_cnt = 0
    max_path_len = 0
    max_depth = 0
    for cur, dirs, files in os.walk(jb_dir, followlinks=False):
        cur_p = Path(cur)
        rel_cur = cur_p.relative_to(jb_dir)
        top = rel_cur.parts[0] if rel_cur.parts else ""
        dir_cnt += 1
        max_depth = max(max_depth, len(rel_cur.parts) + 3)
        for name in list(dirs) + list(files):
            fp = cur_p / name
            rel = fp.relative_to(jb_dir)
            full_target_path = "/private/var/jb/" + rel.as_posix()
            max_path_len = max(max_path_len, len(full_target_path))
            if fp.is_symlink():
                link_cnt += 1
            elif fp.is_file():
                sz = fp.stat().st_size
                file_cnt += 1
                total_bytes += sz
                if top in ("Library", "etc", "var", "tmp"):
                    graft_copy_bytes += sz

    assert max_path_len < 480, f"Path too long for init.c 512 B buffer: {max_path_len}"
    assert max_depth < 24, f"Directory too deep for var_store MAX_DEPTH=32: {max_depth}"
    assert (jb_dir / "Applications/Sileo.app/giveMeRoot").stat().st_mode & stat.S_ISUID, "giveMeRoot lost S_ISUID!"
    assert (jb_dir / "Library/MobileSubstrate/DynamicLibraries").is_symlink(), "DynamicLibraries must be symlink!"

    pkg_count = len(parse_stanzas(status_text))
    summary = {
        "jb_root": str(jb_dir),
        "packages": pkg_count,
        "sileo_version": SILEO_VERSION,
        "ellekit_version": ELLEKIT_VERSION,
        "files": file_cnt,
        "dirs": dir_cnt,
        "symlinks": link_cnt,
        "raw_bytes": total_bytes,
        "raw_mib": round(total_bytes / (1024 ** 2), 2),
        "graft_copy_bytes": graft_copy_bytes,
        "graft_copy_mib": round(graft_copy_bytes / (1024 ** 2), 2),
        "max_path_len": max_path_len,
        "max_depth": max_depth,
        "unmet_deps": 0,
    }
    print(
        f"  /var/jb summary: {pkg_count} pkgs, {file_cnt} files / {dir_cnt} dirs / {link_cnt} symlinks, "
        f"raw={summary['raw_mib']:.2f} MiB, graft_copy={summary['graft_copy_mib']:.2f} MiB, "
        f"max_path={max_path_len}, max_depth={max_depth}",
        flush=True,
    )
    return summary


# ---- Integration helpers for @integrator (build_system_zh_t93.py & pack_trial114.py) ----

def stage_jb_into_sysroot(sysroot: Path, jb_root: Optional[Path] = None) -> Dict[str, object]:
    """Copy staged /var/jb -> sysroot/jb, mirror Sileo.app -> sysroot/Applications/, and link SILEO_BIN."""
    src_jb = jb_root or (DEFAULT_STAGE_DIR / "root/var/jb")
    assert src_jb.is_dir(), f"Missing staged jb root: {src_jb} (run build_jb_t114.py first)"
    assert (src_jb / "Applications/Sileo.app/giveMeRoot").stat().st_mode & stat.S_ISUID, "giveMeRoot S_ISUID missing"

    dst_jb = sysroot / "jb"
    if dst_jb.exists() or dst_jb.is_symlink():
        shutil.rmtree(dst_jb)
    subprocess.run(["cp", "-a", str(src_jb), str(dst_jb)], check=True)

    # Mirror Sileo.app into /Applications so iOS LaunchServices registers it natively at boot
    apps_dir = sysroot / "Applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    mirrored_apps = []
    jb_apps_dir = dst_jb / "Applications"
    if jb_apps_dir.is_dir():
        for app in sorted(jb_apps_dir.glob("*.app")):
            if not app.is_dir():
                continue
            dst_app = apps_dir / app.name
            if dst_app.exists() or dst_app.is_symlink():
                shutil.rmtree(dst_app)
            subprocess.run(["cp", "-a", str(app), str(dst_app)], check=True)
            mirrored_apps.append(app.name)

    # Sileo runs /bin/{chmod,cp,mkdir,mv,rm}; stock iOS /bin only has df and ps
    bin_dir = sysroot / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    linked_bins = []
    for cmd in SILEO_BIN_LINKS:
        dst_cmd = bin_dir / cmd
        if dst_cmd.is_symlink():
            dst_cmd.unlink()
        elif dst_cmd.exists():
            continue  # Never overwrite a real Apple system binary
        os.symlink(f"/var/jb/usr/bin/{cmd}", dst_cmd)
        linked_bins.append(cmd)

    assert (apps_dir / "Sileo.app/giveMeRoot").stat().st_mode & stat.S_ISUID, "Mirrored giveMeRoot lost S_ISUID!"
    return {"dst_jb": str(dst_jb), "mirrored_apps": mirrored_apps, "linked_bins": linked_bins}


def stage_jb_into_ramdisk(
    stage_root: Path,
    tweaks_dylib: Optional[Path] = None,
    authorized_keys: Optional[Path] = None,
) -> Dict[str, object]:
    """Wire fat libredwood-tweaks.dylib, LaunchDaemons, inject.conf, and optional authorized_keys into ramdisk."""
    src_dylib = tweaks_dylib or DEFAULT_TWEAKS_OUT
    assert src_dylib.is_file(), f"Missing compiled libredwood-tweaks.dylib: {src_dylib}"

    lib_dir = stage_root / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    dst_dylib = lib_dir / "libredwood-tweaks.dylib"
    shutil.copy2(src_dylib, dst_dylib)
    os.chmod(dst_dylib, 0o755)

    bin_dir = stage_root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    dst_boot_sh = bin_dir / "jb-boot.sh"
    dst_boot_sh.write_text(render_jb_boot_sh(), encoding="utf-8", newline="\n")
    os.chmod(dst_boot_sh, 0o755)

    ld_dir = stage_root / "LaunchDaemons"
    ld_dir.mkdir(parents=True, exist_ok=True)
    daemons = render_jb_launch_daemons()
    for name, raw in daemons.items():
        p = ld_dir / name
        p.write_bytes(raw)
        os.chmod(p, 0o644)

    inject_path = stage_root / "etc/inject.conf"
    existing = inject_path.read_text(encoding="utf-8", errors="replace") if inject_path.is_file() else ""
    updated = build_inject_conf_with_jb(existing)
    inject_path.write_text(updated, encoding="utf-8", newline="\n")

    ssh_keys_installed = False
    if authorized_keys is not None:
        assert authorized_keys.is_file(), f"Missing authorized_keys: {authorized_keys}"
        key_text = authorized_keys.read_text(encoding="utf-8", errors="replace")
        assert "PRIVATE KEY" not in key_text, "REFUSED: private key detected in authorized_keys input!"
        ssh_dir = stage_root / "var/root/.ssh"
        ssh_dir.mkdir(parents=True, exist_ok=True)
        dst_keys = ssh_dir / "authorized_keys"
        dst_keys.write_text(key_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        os.chmod(dst_keys, 0o600)

        var_skel = stage_root / "etc/var.skel"
        if var_skel.is_file():
            skel = var_skel.read_text(encoding="utf-8", errors="replace")
            if not skel.endswith("\n"):
                skel += "\n"
            for ln in (
                "d\t700\t0\t0\t/private/var/root/.ssh",
                "f\t600\t0\t0\t/private/var/root/.ssh/authorized_keys\t/var/root/.ssh/authorized_keys",
            ):
                if ln not in skel:
                    skel += ln + "\n"
            assert len(skel.encode("utf-8")) < 16000, "var.skel too large for init.c 16 KiB buffer"
            var_skel.write_text(skel, encoding="utf-8", newline="\n")
        ssh_keys_installed = True

    assert dst_dylib.is_file(), "libredwood-tweaks.dylib missing after staging"
    assert dst_boot_sh.is_file(), "bin/jb-boot.sh missing after staging"
    return {
        "tweaks_dylib": str(dst_dylib),
        "jb_boot_sh": str(dst_boot_sh),
        "launch_daemons": sorted(daemons.keys()),
        "inject_conf_bytes": len(updated.encode("utf-8")),
        "ssh_keys_installed": ssh_keys_installed,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify /var/jb rootless jailbreak suite for NX789J iOS 26")
    ap.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help="Download cache directory")
    ap.add_argument("--stage-dir", type=Path, default=DEFAULT_STAGE_DIR, help="Staged output directory")
    ap.add_argument("--tweaks-src", type=Path, default=DEFAULT_TWEAKS_SRC, help="inject_tweaks_nx789j.c path")
    ap.add_argument("--tweaks-out", type=Path, default=DEFAULT_TWEAKS_OUT, help="Output fat libredwood-tweaks.dylib path")
    ap.add_argument("--offline", action="store_true", help="Use cached downloads only (fail if missing)")
    ap.add_argument("--dylib-only", action="store_true", help="Only compile & verify fat libredwood-tweaks.dylib")
    args = ap.parse_args()

    tweaks_info = compile_tweaks_dylib(args.tweaks_src, args.tweaks_out)
    if args.dylib_only:
        print("BUILD_JB_T114_DYLIB_OK")
        return 0

    jb_summary = build_jb_tree(args.cache_dir, args.stage_dir, offline=args.offline)
    # Mirror compiled dylib into stage_dir/lib as well for self-contained artifacts
    (args.stage_dir / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.tweaks_out, args.stage_dir / "lib/libredwood-tweaks.dylib")
    os.chmod(args.stage_dir / "lib/libredwood-tweaks.dylib", 0o755)

    manifest = {"tweaks_dylib": tweaks_info, "jb_tree": jb_summary}
    (args.stage_dir / "jb_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"\nManifest written: {args.stage_dir / 'jb_manifest.json'}")
    print("BUILD_JB_T114_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
