#!/usr/bin/env python3
"""Pack NX789J stage2 trial-65: Upstream SM8750 peach WCN7860 QMI/SAR/SBS/5GHz/post-hot-rst fixes + trial-63 configd/HTT/Keychain fixes."""
import hashlib
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = BASE / "repo"
USERLAND_DIR = REPO / "userland/userland"
USERLAND_ROOT = USERLAND_DIR / "root"
IOS26PRO = REPO / "ios26pro"
ROOTFS_DIR = IOS26PRO / "rootfs"
CRYPTEX_DIR = IOS26PRO / "cryptex"
METALLIB_CACHE = BASE / "metallib-cache"
MKAPFS = REPO / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO / "userland/tools/apfs/check-image.sh"
MKPAYLOAD = REPO / "base/xnuloader/mkpayload.py"
LOADER = BASE / "out/loader-nx789j.efi"
KERNEL = BASE / "out/mach.development.bcm2837"
GPU2_DIR = BASE / "gpu2-prebuilt"
STAGE2 = Path("/mnt/l/hakios-artifacts/nx789j/stage2")
TRIAL15_BOOT = STAGE2 / "trial-15-input/boot.img"
STAGING_FILES = STAGE2 / "trial-24-staging"
T59_LIB = STAGE2 / "trial-59-staging/libredwood26.dylib"
T51_SINK = STAGE2 / "trial-51-staging/pandora_sink"
HOTD_BIN = STAGE2 / "trial-59-staging/hotd"
FW_DIR = STAGE2 / "trial-26-staging/fw"
OUT_DIR = STAGE2 / "trial-65-input"
NEW_TURNIP = Path("/root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib")
NEW_PLUGIN = Path("/root/hakios-nx789j/gpu2-work/out-plugin/RedwoodMetal.bundle/RedwoodMetal")
TMP_TEST = BASE / "tmp_test"
STAGE_ROOT = TMP_TEST / "stage2_trial65_root"

EXPECTED_KERNEL_SHA256 = "798bb808c8081b10459225690f13d257c29a10c9e22c12f5692ce9eaba72f701"
EXPECTED_T57_VENDOR_BOOT_SHA256 = "5f1138a85c47fea04a73a2c06706ac1961c8af3d0f4ed0be037e1739d6d04da6"

sys.path.insert(0, str(BASE))
sys.path.insert(0, "/mnt/h/UniXNU/scripts")
import pack_nx789j_bootimg  # noqa: E402
from unixnu import vendor_boot  # noqa: E402

FW_FILES = [
    "gen80000_aqe.fw",
    "gen80000_gmu.bin",
    "gen80000_sqe.fw",
    "gen80000_zap.mbn",
]

FRAMEWORK_OVERLAYS = [
    ("QuartzCore.framework", "System/Library/Frameworks/QuartzCore.framework"),
    ("MPSCore.framework", "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSCore.framework"),
    ("MPSImage.framework", "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSImage.framework"),
    ("MPSFunctions.framework", "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSFunctions.framework"),
    ("MPSMatrix.framework", "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSMatrix.framework"),
    ("MPSRayIntersector.framework", "System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSRayIntersector.framework"),
    ("SiriUICore.framework", "System/Library/PrivateFrameworks/SiriUICore.framework"),
    ("SiriSharedUI.framework", "System/Library/PrivateFrameworks/SiriSharedUI.framework"),
    ("CoreUI.framework", "System/Library/PrivateFrameworks/CoreUI.framework"),
    ("RenderBox.framework", "System/Library/PrivateFrameworks/RenderBox.framework"),
    ("CoreImage.framework", "System/Library/Frameworks/CoreImage.framework"),
    ("IconRendering.framework", "System/Library/PrivateFrameworks/IconRendering.framework"),
    ("ImageIO.framework", "System/Library/Frameworks/ImageIO.framework"),
    ("Metal.framework", "System/Library/Frameworks/Metal.framework"),
    ("VectorKit.framework", "System/Library/PrivateFrameworks/VectorKit.framework"),
    ("ClockKitUI.framework", "System/Library/PrivateFrameworks/ClockKitUI.framework"),
    ("PassKitUIFoundation.framework", "System/Library/PrivateFrameworks/PassKitUIFoundation.framework"),
    ("PhotosUIPrivate.framework", "System/Library/PrivateFrameworks/PhotosUIPrivate.framework"),
    ("ActivityRingsUI.framework", "System/Library/PrivateFrameworks/ActivityRingsUI.framework"),
    ("WatchFacesWallpaperSupport.framework", "System/Library/PrivateFrameworks/WatchFacesWallpaperSupport.framework"),
    ("LocalAuthenticationPrivateUI.framework", "System/Library/PrivateFrameworks/LocalAuthenticationPrivateUI.framework"),
    ("TextAnimationSupport.framework", "System/Library/PrivateFrameworks/TextAnimationSupport.framework"),
    ("TextInputUI.framework", "System/Library/PrivateFrameworks/TextInputUI.framework"),
    ("HealthExperienceUI.framework", "System/Library/PrivateFrameworks/HealthExperienceUI.framework"),
    ("HomeAccessoryControlUI.framework", "System/Library/PrivateFrameworks/HomeAccessoryControlUI.framework"),
    ("Charts.framework", "System/Library/Frameworks/Charts.framework"),
    ("Contacts.framework", "System/Library/Frameworks/Contacts.framework"),
    ("MediaCoreUI.framework", "System/Library/PrivateFrameworks/MediaCoreUI.framework"),
    ("MusicUI.framework", "System/Library/PrivateFrameworks/MusicUI.framework"),
    ("SetupAssistantSupportUI.framework", "System/Library/PrivateFrameworks/SetupAssistantSupportUI.framework"),
    ("VisualIntelligenceUI.framework", "System/Library/PrivateFrameworks/VisualIntelligenceUI.framework"),
    ("Tungsten.framework", "System/Library/PrivateFrameworks/Tungsten.framework"),
    ("StickerKit.framework", "System/Library/Frameworks/StickerKit.framework"),
    ("MetalFX.framework", "System/Library/Frameworks/MetalFX.framework"),
    ("VisionKitCore.framework", "System/Library/PrivateFrameworks/VisionKitCore.framework"),
]


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_xnup(blob: bytes):
    magic, size = struct.unpack_from("<II", blob, 0)
    assert magic == 0x50554E58, f"bad XNUP magic: {magic:#x}"
    pos = 8
    entries = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\0", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos:pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest(), data)
        pos += (esz + 15) & ~15
    return entries


def mtlb_all_entries_have_name(s: bytes):
    """Return function count if every MTLB function entry is non-empty, well-formed, and carries NAME."""
    if len(s) < 88 or s[:4] != b"MTLB" or s[10] > 2:
        return None
    fn_off, fn_size = struct.unpack_from("<QQ", s, 24)
    if fn_off < 88 or fn_off > len(s) - 4 or fn_size > len(s) - fn_off - 4:
        return None
    entries_end = fn_off + 4 + fn_size
    count = struct.unpack_from("<I", s, fn_off)[0]
    if count == 0 or count > fn_size // 8:
        return None
    at = fn_off + 4
    for _ in range(count):
        if at + 8 > entries_end:
            return None
        esz = struct.unpack_from("<I", s, at)[0]
        if esz < 8 or esz > entries_end - at:
            return None
        eend = at + esz
        pos = at + 4
        saw_name = False
        saw_endt = False
        while pos + 4 <= eend:
            fourcc = s[pos:pos + 4]
            if fourcc == b"ENDT":
                if pos + 4 != eend:
                    return None
                saw_endt = True
                break
            if pos + 6 > eend:
                return None
            tlen = struct.unpack_from("<H", s, pos + 4)[0]
            if tlen > eend - (pos + 6):
                return None
            if fourcc == b"NAME":
                saw_name = True
            pos += 6 + tlen
        if not saw_endt or not saw_name:
            return None
        at = eend
    if at != entries_end:
        return None
    return count


def extract_mtlb_payload_bytes(data: bytes, mf_label: str = ""):
    head = data[:4]
    if head == b"MTLB":
        return data, "mtlb"
    if head == b"\xca\xfe\xba\xbe" and len(data) >= 28:
        magic, nfat = struct.unpack_from(">II", data, 0)
        assert magic == 0xCAFEBABE, f"unexpected fat magic: {magic:#x}"
        if nfat <= (len(data) - 8) // 20:
            fallback = None
            for i in range(nfat):
                cputype, _, offset, size, _ = struct.unpack_from(">IIIII", data, 8 + i * 20)
                if offset <= len(data) and size <= len(data) - offset:
                    sub = data[offset:offset + size]
                    if sub[:4] == b"MTLB":
                        if cputype == 0x01000017:
                            return sub, f"fat_slice_{i}_cpu_{cputype:#x}"
                        if fallback is None:
                            fallback = (sub, f"fat_slice_{i}_cpu_{cputype:#x}")
                    elif sub[:4] == b"\xcf\xfa\xed\xfe" and fallback is None:
                        sl, kind = extract_mtlb_payload_bytes(sub, mf_label)
                        if sl is not None:
                            fallback = (sl, f"fat_{kind}")
            if fallback is not None:
                return fallback
        raise AssertionError(f"fat metallib without MTLB slice: {mf_label}")
    if head == b"\xcf\xfa\xed\xfe" and len(data) >= 92:
        best = None
        i = 0
        while i + 92 <= len(data):
            o = data.find(b"MTLB\x01", i)
            if o < 0 or o + 92 > len(data):
                break
            ts = struct.unpack_from("<Q", data, o + 16)[0]
            if 88 <= ts <= len(data) - o:
                cand = data[o:o + ts]
                fn_cnt = mtlb_all_entries_have_name(cand)
                if fn_cnt is not None:
                    key = (fn_cnt, ts)
                    if best is None or key > best[0]:
                        best = (key, cand)
                i = o + ts
            else:
                i = o + 4
        if best is not None:
            return best[1], "agx_macho_slice"
        return None, "agx_macho_no_unspecialized_mtlb"
    return None, f"other_{head.hex()}"


def extract_mtlb_payload(mf: Path):
    return extract_mtlb_payload_bytes(mf.read_bytes(), str(mf))


def build_init_t59() -> Path:
    init_c_src = (USERLAND_DIR / "src/init.c").read_text()
    assert "char conf[4096];" in init_c_src, "expected char conf[4096]; in src/init.c"

    old_bind = '\tcheck(bind_dir("/private/preboot/redwood", "/redwood"), "this image back on /redwood");'
    hot_and_icon_helpers = """
static void
hot_link_dir_entries(const char *src_dir, const char *dst_dir, const char *skip_name)
{
\tchar dbuf[4096];
\toff_t pos = 0;
\tint dfd = open(src_dir, O_RDONLY | O_DIRECTORY, 0);
\tssize_t n;
\tif (dfd < 0) return;
\twhile ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
\t\tssize_t off = 0;
\t\twhile (off < n) {
\t\t\tstruct dirent *de = (struct dirent *)(void *)(dbuf + off);
\t\t\tif (de->d_reclen == 0) break;
\t\t\toff += de->d_reclen;
\t\t\tif (de->d_name[0] == '.' && (de->d_name[1] == '\\0' || (de->d_name[1] == '.' && de->d_name[2] == '\\0')))
\t\t\t\tcontinue;
\t\t\tif (skip_name && strcmp(de->d_name, skip_name) == 0)
\t\t\t\tcontinue;
\t\t\tchar s_path[512], d_path[512];
\t\t\tstrcpy(s_path, join(src_dir, "/", de->d_name));
\t\t\tstrcpy(d_path, join(dst_dir, "/", de->d_name));
\t\t\t(void)symlink(s_path, d_path);
\t\t}
\t}
\tclose(dfd);
}

static void
hot_copy_small(const char *src_path, const char *dst_path, int mode)
{
\tchar buf[4096];
\tint rfd = open(src_path, O_RDONLY, 0);
\tif (rfd < 0) return;
\tint wfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, mode);
\tif (wfd >= 0) {
\t\tssize_t n;
\t\twhile ((n = read(rfd, buf, sizeof(buf))) > 0) {
\t\t\t(void)write(wfd, buf, (size_t)n);
\t\t}
\t\t(void)chmod(dst_path, mode);
\t\tclose(wfd);
\t}
\tclose(rfd);
}

static void
rw_rm_rf(const char *path, int depth)
{
\tstruct stat st;
\tif (depth > 6 || lstat(path, &st) != 0)
\t\treturn;
\tif ((st.st_mode & S_IFMT) == S_IFDIR) {
\t\tchar dbuf[4096];
\t\toff_t pos = 0;
\t\tint dfd = open(path, O_RDONLY | O_DIRECTORY, 0);
\t\tssize_t n;
\t\tif (dfd >= 0) {
\t\t\twhile ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
\t\t\t\tssize_t off = 0;
\t\t\t\twhile (off < n) {
\t\t\t\t\tstruct dirent *de = (struct dirent *)(void *)(dbuf + off);
\t\t\t\t\tif (de->d_reclen == 0) break;
\t\t\t\t\toff += de->d_reclen;
\t\t\t\t\tif (de->d_name[0] == '.' && (de->d_name[1] == '\\0' || (de->d_name[1] == '.' && de->d_name[2] == '\\0')))
\t\t\t\t\t\tcontinue;
\t\t\t\t\tsize_t plen = strlen(path);
\t\t\t\t\tsize_t nlen = strlen(de->d_name);
\t\t\t\t\tchar child[512];
\t\t\t\t\tif (plen + 1 + nlen >= sizeof(child))
\t\t\t\t\t\tcontinue;
\t\t\t\t\tmemcpy(child, path, plen);
\t\t\t\t\tchild[plen] = '/';
\t\t\t\t\tmemcpy(child + plen + 1, de->d_name, nlen + 1);
\t\t\t\t\trw_rm_rf(child, depth + 1);
\t\t\t\t}
\t\t\t}
\t\t\tclose(dfd);
\t\t}
\t\t(void)rmdir(path);
\t} else {
\t\t(void)unlink(path);
\t}
}

static void
sync_gpu_build_icon_cache(void)
{
\tstatic const char *const icon_caches[] = {
\t\t"/Library/Caches/com.apple.iconservices.store",
\t\t"/private/var/Caches/com.apple.iconservices.store",
\t\t"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.iconservices/Library/Caches/com.apple.iconservices.store",
\t};
\tchar cur_id[128], prev_id[128];
\tint cfd = open("/private/preboot/redwood/gpu-build.id", O_RDONLY, 0);
\tif (cfd < 0)
\t\treturn;
\tssize_t clen = read(cfd, cur_id, sizeof(cur_id) - 1);
\tclose(cfd);
\tif (clen <= 0)
\t\treturn;
\tcur_id[clen] = '\\0';

\tssize_t plen = -1;
\tint pfd = open("/private/var/db/redwood-gpu-build.id", O_RDONLY, 0);
\tif (pfd >= 0) {
\t\tplen = read(pfd, prev_id, sizeof(prev_id) - 1);
\t\tclose(pfd);
\t}
\tif (plen == clen && memcmp(cur_id, prev_id, (size_t)clen) == 0) {
\t\treturn;
\t}

\tprintf("init: gpu-build.id changed -> refreshing IconServices cache\\n");
\tfor (size_t i = 0; i < sizeof(icon_caches) / sizeof(icon_caches[0]); i++) {
\t\trw_rm_rf(icon_caches[i], 0);
\t}
\t(void)mkdir("/private/var/db", 0755);
\tint wfd = open("/private/var/db/redwood-gpu-build.id", O_WRONLY | O_CREAT | O_TRUNC, 0644);
\tif (wfd >= 0) {
\t\t(void)write(wfd, cur_id, (size_t)clen);
\t\t(void)chmod("/private/var/db/redwood-gpu-build.id", 0644);
\t\tclose(wfd);
\t}
}

static int
mount_redwood_hot_overlay(void)
{
\tif (mount("ramfs", "/redwood", 0, NULL) != 0) {
\t\treturn bind_dir("/private/preboot/redwood", "/redwood");
\t}
\t{
\t\tchar dbuf[4096];
\t\toff_t pos = 0;
\t\tint dfd = open("/private/preboot/redwood", O_RDONLY | O_DIRECTORY, 0);
\t\tssize_t n;
\t\tif (dfd >= 0) {
\t\t\twhile ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
\t\t\t\tssize_t off = 0;
\t\t\t\twhile (off < n) {
\t\t\t\t\tstruct dirent *de = (struct dirent *)(void *)(dbuf + off);
\t\t\t\t\tif (de->d_reclen == 0) break;
\t\t\t\t\toff += de->d_reclen;
\t\t\t\t\tif (de->d_name[0] == '.' && (de->d_name[1] == '\\0' || (de->d_name[1] == '.' && de->d_name[2] == '\\0')))
\t\t\t\t\t\tcontinue;
\t\t\t\t\tif (strcmp(de->d_name, "lib") == 0 || strcmp(de->d_name, "bin") == 0)
\t\t\t\t\t\tcontinue;
\t\t\t\t\tchar s_path[512], d_path[512];
\t\t\t\t\tstrcpy(s_path, join("/private/preboot/redwood/", de->d_name, ""));
\t\t\t\t\tstrcpy(d_path, join("/redwood/", de->d_name, ""));
\t\t\t\t\t(void)symlink(s_path, d_path);
\t\t\t\t}
\t\t\t}
\t\t\tclose(dfd);
\t\t}
\t}
\t(void)mkdir("/redwood/bin", 0755);
\thot_link_dir_entries("/private/preboot/redwood/bin", "/redwood/bin", NULL);
\t(void)mkdir("/redwood/lib", 0755);
\thot_link_dir_entries("/private/preboot/redwood/lib", "/redwood/lib", "RedwoodMetal.bundle");
\t(void)mkdir("/redwood/lib/RedwoodMetal.bundle", 0755);
\thot_link_dir_entries("/private/preboot/redwood/lib/RedwoodMetal.bundle", "/redwood/lib/RedwoodMetal.bundle", "Info.plist");
\thot_copy_small("/private/preboot/redwood/lib/RedwoodMetal.bundle/Info.plist",
\t    "/redwood/lib/RedwoodMetal.bundle/Info.plist", 0644);
\treturn 1;
}
"""

    assert init_c_src.count(old_bind) == 1, "old_bind mismatch"
    assert init_c_src.count("\trestore_var();\n") == 1, "restore_var mismatch"
    init_c_src = init_c_src.replace(
        "static void\nmount_cryptex(",
        hot_and_icon_helpers + "\nstatic void\nmount_cryptex(",
        1,
    )
    init_c_src = init_c_src.replace(
        old_bind,
        '\tcheck(mount_redwood_hot_overlay(), "writable ramfs hot-overlay on /redwood (lib/bin)");',
        1,
    )
    init_c_src = init_c_src.replace(
        "\trestore_var();\n",
        "\trestore_var();\n\tsync_gpu_build_icon_cache();\n",
        1,
    )

    needle = '\ttest_time();\n\n\tprintf("\\n=== %d checks, %d failed ===\\n", checks, failures);'
    rows = '\t\t\t{ "/LaunchDaemons", "/System/Library/LaunchDaemons" },\n' + "\n".join(
        f'\t\t\t{{ "/frameworks/{name}", "/{sys_rel}" }},'
        for name, sys_rel in FRAMEWORK_OVERLAYS
    )
    patch = (
        "\ttest_time();\n"
        "\t{\n"
        "\t\tstatic const struct {\n"
        "\t\t\tconst char *rel;\n"
        "\t\t\tconst char *dst;\n"
        "\t\t} fw_binds[] = {\n"
        f"{rows}\n"
        "\t\t};\n"
        "\t\tstruct stat fw_st;\n"
        "\t\tsize_t i;\n"
        "\n"
        "\t\tfor (i = 0; i < sizeof(fw_binds) / sizeof(fw_binds[0]); i++) {\n"
        "\t\t\tconst char *from = in_image(fw_binds[i].rel);\n"
        "\t\t\tif (stat(from, &fw_st) == 0) {\n"
        "\t\t\t\tcheck(bind_dir(from, fw_binds[i].dst),\n"
        "\t\t\t\t    fw_binds[i].rel);\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n\n"
        '\tprintf("\\n=== %d checks, %d failed ===\\n", checks, failures);'
    )
    assert init_c_src.count(needle) == 1, "needle mismatch in src/init.c"

    TMP_TEST.mkdir(parents=True, exist_ok=True)
    init_t59_c = TMP_TEST / "init_t59.c"
    init_t59_bin = TMP_TEST / "init_t59"
    init_t59_c.write_text(init_c_src.replace(needle, patch, 1))

    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    subprocess.run([
        "xnu-clang", "-arch", "arm64e", "-Os", "-static", "-nostdlib",
        "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-Wall", "-Wextra", "-Ilibmini",
        "-Wl,-e,_start", "-Wl,-pagezero_size,0x100000000",
        "-o", str(init_t59_bin),
        str(init_t59_c), "obj/mini.o", "obj/start.o",
    ], cwd=USERLAND_DIR, env=env, check=True)
    subprocess.run(["codesign", "-f", "-s", "-", str(init_t59_bin)], env=env, check=True)
    subprocess.run(["codesign", "-v", str(init_t59_bin)], env=env, check=True)
    os.chmod(init_t59_bin, 0o755)
    print(f"built {init_t59_bin}: {init_t59_bin.stat().st_size} B (sha256={sha256_file(init_t59_bin)})")
    return init_t59_bin


def stage_frameworks():
    fw_base = STAGE_ROOT / "frameworks"
    fw_base.mkdir(parents=True, exist_ok=True)
    os.chmod(fw_base, 0o755)

    intra_links = 0
    intra_saved = 0
    skipped_ci_bins = 0
    for name, sys_rel in FRAMEWORK_OVERLAYS:
        src_rootfs = ROOTFS_DIR / sys_rel
        assert src_rootfs.is_dir(), f"missing rootfs framework dir: {src_rootfs}"
        dst = fw_base / name
        shutil.copytree(src_rootfs, dst, symlinks=True, dirs_exist_ok=True)
        resolved_files = {}
        for src_dir in (METALLIB_CACHE / sys_rel, CRYPTEX_DIR / sys_rel):
            if src_dir.is_dir():
                for mf in sorted(src_dir.rglob("*.metallib")):
                    if name == "Metal.framework" and mf.name == "MTLBVHBuilder.metallib":
                        continue
                    if name == "CoreImage.framework" and mf.name.endswith("_bin.metallib") and mf.name != "ubershader_archive_bin.metallib":
                        skipped_ci_bins += 1
                        continue
                    rel_mf = mf.relative_to(src_dir)
                    resolved_files[rel_mf] = mf

        chosen = {}
        fw_canonical_by_sha = {}
        ordered = sorted(
            resolved_files.items(),
            key=lambda kv: (
                kv[0].name != "default.metallib",
                kv[0].name != "ci_ubershader.metallib",
                str(kv[0]),
            ),
        )
        for rel_mf, mf in ordered:
            payload, _ = extract_mtlb_payload(mf)
            if payload is None:
                continue
            assert payload[:4] == b"MTLB"
            target_mf = dst / rel_mf
            target_mf.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(target_mf.parent, 0o755)
            h = hashlib.sha256(payload).hexdigest()
            if h in fw_canonical_by_sha:
                if target_mf.exists() or target_mf.is_symlink():
                    target_mf.unlink()
                rel_target = os.path.relpath(fw_canonical_by_sha[h], start=target_mf.parent)
                os.symlink(rel_target, target_mf)
                intra_links += 1
                intra_saved += len(payload)
            else:
                target_mf.write_bytes(payload)
                os.chmod(target_mf, 0o644)
                fw_canonical_by_sha[h] = target_mf
            chosen[str(rel_mf)] = len(payload)
        assert chosen, f"no valid MTLB .metallib found for {sys_rel}"
        os.chmod(dst, 0o755)
    print(
        f"staged {len(FRAMEWORK_OVERLAYS)} framework metallib overlays "
        f"(intra_fw_symlinks={intra_links}, saved={intra_saved / 1024:.1f} KiB, skipped_ci_bins={skipped_ci_bins})"
    )


def stage_metallib_cache(max_file_bytes: int = 150_000):
    covered = {name for name, _ in FRAMEWORK_OVERLAYS}
    keep_faces = {
        "KaleidoscopeFaceBundle.bundle",
        "NTKUnity2025FaceBundle.bundle",
        "NTKPride2026FaceBundleFaceBundle.bundle",
    }
    keep_ui_frameworks = {
        "PhotosUICore.framework",
        "PhotoImaging.framework",
        "PhotosSpatialMedia.framework",
        "PhotosSpatialMediaCore.framework",
        "PhotosensitivityProcessing.framework",
        "NeutrinoCore.framework",
        "CameraUI.framework",
        "CMPhoto.framework",
        "CMCapture.framework",
        "AppleCVAPhoto.framework",
        "Vision.framework",
        "VideoProcessing.framework",
        "PencilKit.framework",
        "WeatherUI.framework",
        "WeatherMaps.framework",
        "NanoUniverse.framework",
        "PassKitUI.framework",
        "ChatKit.framework",
        "SpriteKit.framework",
        "TextRecognition.framework",
        "FitnessUI.framework",
        "FMFindingUI.framework",
        "MonogramPosterExtension.appex",
    }
    skip_dirs = {
        "VideoProcessors",
        "CorePhotogrammetry.framework",
        "DeepVideoProcessingCore.framework",
        "MetalTools.framework",
        "GPUToolsCapture.framework",
        "GLToolsCore.framework",
        "GPUCompiler.framework",
        "ARKitCore.framework",
        "ARKitUI.framework",
        "CoreRE.framework",
        "CoreRE3DGSFoundation.framework",
        "GESS.framework",
        "RoomPlan.framework",
        "AppleDepth.framework",
    }
    dst_root = STAGE_ROOT / "metallib-cache"
    dst_root.mkdir(parents=True, exist_ok=True)
    os.chmod(dst_root, 0o755)

    staged = 0
    unique_files = 0
    dedup_links = 0
    macho_sliced = 0
    unique_bytes = 0
    total_raw_bytes = 0
    saved_bytes = 0
    found_ui = set()
    canonical_by_sha = {}

    for mf in sorted(METALLIB_CACHE.rglob("*.metallib")):
        rel = mf.relative_to(METALLIB_CACHE)
        if any(sd in rel.parts for sd in skip_dirs):
            continue
        if "FaceBundles" in rel.parts and not any(f in rel.parts for f in keep_faces):
            continue
        if any(fw in rel.parts for fw in covered):
            continue
        on_disk = (ROOTFS_DIR / rel) if (ROOTFS_DIR / rel).is_file() else ((CRYPTEX_DIR / rel) if (CRYPTEX_DIR / rel).is_file() else None)
        if on_disk and on_disk.read_bytes()[:4] == b"MTLB":
            continue
        payload, kind = extract_mtlb_payload(mf)
        if payload is None or payload[:4] != b"MTLB":
            continue
        is_ui_keep = any(fw in rel.parts for fw in keep_ui_frameworks)
        if len(payload) > max_file_bytes and not is_ui_keep:
            continue
        for fw in keep_ui_frameworks:
            if fw in rel.parts:
                found_ui.add(fw)
        if kind == "agx_macho_slice":
            macho_sliced += 1

        dst = dst_root / rel
        cur_p = dst_root
        for part in rel.parts[:-1]:
            cur_p = cur_p / part
            if not cur_p.exists():
                cur_p.mkdir(exist_ok=True)
            os.chmod(cur_p, 0o755)

        h = hashlib.sha256(payload).hexdigest()
        total_raw_bytes += len(payload)
        if h in canonical_by_sha:
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            rel_target = os.path.relpath(canonical_by_sha[h], start=dst.parent)
            os.symlink(rel_target, dst)
            dedup_links += 1
            saved_bytes += len(payload)
        else:
            dst.write_bytes(payload)
            os.chmod(dst, 0o644)
            canonical_by_sha[h] = dst
            unique_files += 1
            unique_bytes += len(payload)
        staged += 1

    missing_ui = sorted(keep_ui_frameworks - found_ui)
    assert not missing_ui, f"missing expected UI framework metallibs in cache: {missing_ui}"
    stats = {
        "staged_entries": staged,
        "unique_files": unique_files,
        "dedup_symlinks": dedup_links,
        "agx_macho_sliced": macho_sliced,
        "unique_bytes": unique_bytes,
        "total_raw_bytes": total_raw_bytes,
        "dedup_saved_bytes": saved_bytes,
    }
    print(
        f"staged /redwood/metallib-cache: {staged} entries ({unique_files} unique files, "
        f"{dedup_links} symlinks, {macho_sliced} agx_macho_slice), "
        f"{unique_bytes / (1024*1024):.2f} MiB unique / {total_raw_bytes / (1024*1024):.2f} MiB logical "
        f"(saved {saved_bytes / 1024:.1f} KiB)"
    )
    return stats


def main():
    for req in (
        GPU2_DIR / "RedwoodMetal.bundle/libvulkan_freedreno.dylib",
        GPU2_DIR / "RedwoodMetal.bundle/Info.plist",
        GPU2_DIR / "NativeAdrenoMetal.clients",
        GPU2_DIR / "vktest",
        GPU2_DIR / "mtltest",
        T59_LIB,
        T51_SINK,
        HOTD_BIN,
        NEW_TURNIP,
        NEW_PLUGIN,
    ):
        assert req.is_file(), f"missing artifact: {req}"
    assert sha256_file(KERNEL) == EXPECTED_KERNEL_SHA256, (
        f"unexpected kernel sha256: {sha256_file(KERNEL)}"
    )

    init_t59_bin = build_init_t59()

    if STAGE_ROOT.exists():
        shutil.rmtree(STAGE_ROOT)
    shutil.copytree(USERLAND_ROOT, STAGE_ROOT, symlinks=True)

    init_dst = STAGE_ROOT / "sbin/init"
    shutil.copy2(init_t59_bin, init_dst)
    os.chmod(init_dst, 0o755)
    stage_frameworks()
    cache_stats = stage_metallib_cache()

    lib_dst = STAGE_ROOT / "lib/libredwood26.dylib"
    shutil.copy2(T59_LIB, lib_dst)
    os.chmod(lib_dst, 0o755)
    print(f"staged /redwood/lib/libredwood26.dylib ({lib_dst.stat().st_size} B, sha256={sha256_file(lib_dst)})")

    sink_dst = STAGE_ROOT / "bin/pandora_sink"
    shutil.copy2(T51_SINK, sink_dst)
    os.chmod(sink_dst, 0o755)

    hotd_dst = STAGE_ROOT / "bin/hotd"
    shutil.copy2(HOTD_BIN, hotd_dst)
    os.chmod(hotd_dst, 0o755)
    print(f"staged /redwood/bin/hotd ({hotd_dst.stat().st_size} B, sha256={sha256_file(hotd_dst)})")

    (STAGE_ROOT / "var/keybags").mkdir(parents=True, exist_ok=True)
    os.chmod(STAGE_ROOT / "var/keybags", 0o755)
    shutil.copy2(STAGING_FILES / "persona.kb", STAGE_ROOT / "var/keybags/persona.kb")
    os.chmod(STAGE_ROOT / "var/keybags/persona.kb", 0o644)

    (STAGE_ROOT / "var/mc").mkdir(parents=True, exist_ok=True)
    os.chmod(STAGE_ROOT / "var/mc", 0o755)
    shutil.copy2(STAGING_FILES / "MCMeta.plist", STAGE_ROOT / "var/mc/MCMeta.plist")
    os.chmod(STAGE_ROOT / "var/mc/MCMeta.plist", 0o644)

    fw_dst_dir = STAGE_ROOT / "fw"
    fw_dst_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(fw_dst_dir, 0o755)
    for fn in FW_FILES:
        src = FW_DIR / fn
        assert src.is_file(), f"missing GPU firmware: {src}"
        dst = fw_dst_dir / fn
        shutil.copy2(src, dst)
        os.chmod(dst, 0o644)

    bundle_dst = STAGE_ROOT / "lib/RedwoodMetal.bundle"
    if bundle_dst.exists():
        shutil.rmtree(bundle_dst)
    shutil.copytree(GPU2_DIR / "RedwoodMetal.bundle", bundle_dst, symlinks=True)
    shutil.copy2(NEW_TURNIP, bundle_dst / "libvulkan_freedreno.dylib")
    shutil.copy2(NEW_PLUGIN, bundle_dst / "RedwoodMetal")
    turnip_sha = sha256_file(NEW_TURNIP)
    plugin_sha = sha256_file(NEW_PLUGIN)
    gpu_build_id = f"{turnip_sha[:16]}-{plugin_sha[:16]}\n"
    (STAGE_ROOT / "gpu-build.id").write_text(gpu_build_id, encoding="utf-8")
    os.chmod(STAGE_ROOT / "gpu-build.id", 0o644)
    print(f"staged /redwood/gpu-build.id: {gpu_build_id.strip()}")
    print(f"staged Turnip ({NEW_TURNIP.stat().st_size} B, sha256={turnip_sha})")
    print(f"staged RedwoodMetal ({NEW_PLUGIN.stat().st_size} B, sha256={plugin_sha})")
    os.chmod(bundle_dst, 0o755)
    os.chmod(bundle_dst / "RedwoodMetal", 0o755)
    os.chmod(bundle_dst / "libvulkan_freedreno.dylib", 0o755)
    os.chmod(bundle_dst / "Info.plist", 0o644)
    for root_dir, dirs, files in os.walk(bundle_dst):
        for d in dirs:
            os.chmod(Path(root_dir) / d, 0o755)
        for f in files:
            p = Path(root_dir) / f
            if p.name not in ("RedwoodMetal", "libvulkan_freedreno.dylib"):
                os.chmod(p, 0o644)

    shutil.copy2(GPU2_DIR / "NativeAdrenoMetal.clients", STAGE_ROOT / "lib/NativeAdrenoMetal.clients")
    os.chmod(STAGE_ROOT / "lib/NativeAdrenoMetal.clients", 0o644)
    shutil.copy2(GPU2_DIR / "vktest", STAGE_ROOT / "bin/vktest")
    os.chmod(STAGE_ROOT / "bin/vktest", 0o755)
    shutil.copy2(GPU2_DIR / "mtltest", STAGE_ROOT / "bin/mtltest")
    os.chmod(STAGE_ROOT / "bin/mtltest", 0o755)

    share_gpu2 = STAGE_ROOT / "share/gpu2"
    share_gpu2.mkdir(parents=True, exist_ok=True)
    os.chmod(STAGE_ROOT / "share", 0o755)
    os.chmod(share_gpu2, 0o755)
    turnip_link = share_gpu2 / "libvulkan_freedreno.dylib"
    if turnip_link.exists() or turnip_link.is_symlink():
        turnip_link.unlink()
    os.symlink("/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib", turnip_link)

    skel_add = (
        "d\t755\t0\t0\t/private/var/keybags\n"
        "f\t644\t0\t0\t/private/var/keybags/persona.kb\t/var/keybags/persona.kb\n"
        "d\t755\t0\t0\t/private/var/containers/Shared/SystemGroup\n"
        "d\t755\t501\t501\t/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles\n"
        "d\t755\t501\t501\t/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library\n"
        "d\t755\t501\t501\t/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles\n"
        "d\t755\t501\t501\t/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/PublicInfo\n"
        "f\t644\t501\t501\t/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles/Library/ConfigurationProfiles/PublicInfo/MCMeta.plist\t/var/mc/MCMeta.plist\n"
        "d\t755\t501\t501\t/private/var/mobile/Library/UserConfigurationProfiles\n"
        "d\t755\t501\t501\t/private/var/mobile/Library/UserConfigurationProfiles/PublicInfo\n"
        "f\t644\t501\t501\t/private/var/mobile/Library/UserConfigurationProfiles/PublicInfo/MCMeta.plist\t/var/mc/MCMeta.plist\n"
    )
    var_skel = STAGE_ROOT / "etc/var.skel"
    var_skel.write_text(var_skel.read_text() + skel_add)
    os.chmod(var_skel, 0o644)
    assert var_skel.stat().st_size < 16384

    inject_text = (
        "/redwood/lib/libredwood26.dylib "
        "backboardd SpringBoard PosterBoard runningboardd lsd "
        "containermanagerd containermanagerd_system installd installcoordinationd "
        "com.apple.MobileInstallationHelperService profiled chronod iconservicesagent "
        "SBRendererService WidgetRenderer_Default WidgetRenderer_Activities "
        "CollectionsPoster GradientPosterExtension WeatherWidget CalendarWidgetExtension "
        "SleepWidgetExtension GeneralMapsWidget PhotosReliveWidget Preferences Spotlight "
        "Photos PhotosUIService MobileSlideShow ScreenshotServicesService photolibraryd mediaanalysisd MobileCal MobileSafari Maps MobileNotes "
        "com.apple.WebKit.WebContent com.apple.WebKit.GPU com.apple.WebKit.Networking "
        "Weather Calculator Reminders Contacts Files MobileTimer Passbook Passwords Compass Measure VoiceMemos assetsd "
        "KaleidoscopePoster AegirPoster Unity2025Poster UnityPoster WeatherPoster PridePosterExtension MonogramPosterExtension\n"
    )
    inject_conf = STAGE_ROOT / "etc/inject.conf"
    inject_conf.write_text(inject_text)
    os.chmod(inject_conf, 0o644)
    print(f"inject.conf size={inject_conf.stat().st_size} B")
    assert inject_conf.stat().st_size < 1024

    ld_dir = STAGE_ROOT / "LaunchDaemons"
    # Do NOT copy raw com.apple.remindd.plist: /usr/libexec/remindd does not exist on the DSU OS volume,
    # causing launchd to hold com.apple.remindd Mach ports in failed-init limbo and deadlock
    # calaccessd -> contextstored -> dasd / PowerUIAgent -> assetsd (Screenshot->Photos) & Preferences!
    remindd_dst = ld_dir / "com.apple.remindd.plist"
    if remindd_dst.exists():
        remindd_dst.unlink()

    hotd_plist = ld_dir / "com.redwood.hotd.plist"
    hotd_plist.write_bytes(plistlib.dumps({
        "Label": "com.redwood.hotd",
        "ProgramArguments": ["/redwood/bin/hotd"],
        "UserName": "root",
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
    }, fmt=plistlib.FMT_XML))
    os.chmod(hotd_plist, 0o644)

    sb_plist = ld_dir / "com.apple.SpringBoard.plist"
    sb_data = plistlib.loads(sb_plist.read_bytes())
    sb_env = dict(sb_data.get("EnvironmentVariables") or {})
    for k in ("OS_ACTIVITY_DT_MODE", "ACTIVITY_LOG_STDERR", "CFLOG_FORCE_STDERR"):
        sb_env.pop(k, None)
    sb_env["FORCE_SOFTWARE_RENDERER"] = "1"
    sb_data["EnvironmentVariables"] = sb_env
    sb_data["StandardErrorPath"] = "/dev/null"
    sb_data["StandardOutPath"] = "/dev/null"
    sb_plist.write_bytes(plistlib.dumps(sb_data, fmt=plistlib.FMT_XML))
    os.chmod(sb_plist, 0o644)

    cc_dst = ld_dir / "com.apple.CommCenter.plist"
    if cc_dst.exists():
        cc_dst.unlink()
    for p in sorted(ld_dir.glob("*.plist")):
        if p.name.startswith("com.redwood."):
            continue
        raw = p.read_bytes()
        fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
        d = plistlib.loads(raw)
        env = dict(d.get("EnvironmentVariables") or {})
        changed = False
        for k in ("OS_ACTIVITY_DT_MODE", "ACTIVITY_LOG_STDERR", "CFLOG_FORCE_STDERR"):
            if k in env:
                env.pop(k, None)
                changed = True
        if p.name == "com.apple.iconservices.iconservicesagent.plist":
            if env.get("FORCE_SOFTWARE_RENDERER") != "1":
                env["FORCE_SOFTWARE_RENDERER"] = "1"
                changed = True
        if d.get("StandardOutPath") != "/dev/null":
            d["StandardOutPath"] = "/dev/null"
            changed = True
        if d.get("StandardErrorPath") != "/dev/null":
            d["StandardErrorPath"] = "/dev/null"
            changed = True
        if changed:
            if env:
                d["EnvironmentVariables"] = env
            else:
                d.pop("EnvironmentVariables", None)
            p.write_bytes(plistlib.dumps(d, fmt=fmt))
            os.chmod(p, 0o644)

    rc_path = STAGE_ROOT / "etc/rc"
    rc_path.write_text(
        "# Run Turnip/RedwoodGPU smoke test and register RedwoodMetal.bundle before launchd.\n"
        "/redwood/bin/vktest\n"
        "/redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice\n"
        "exec /sbin/launchd.ios\n"
    )
    os.chmod(rc_path, 0o755)

    rc_jobs = STAGE_ROOT / "etc/rc.jobs"
    rc_jobs.write_text(
        "# Commands run by the launchd job com.redwood.demo.\n"
        "/redwood/bin/hello_dyn started by launchd\n"
        "/redwood/bin/svc_test\n"
        "/redwood/bin/surf_test\n"
        "/redwood/bin/metal_props show\n"
        "/redwood/bin/rwtouch wait 30 tap 0.5 0.5 wait 1 swipe 0.5 0.985 0.5 0.35 250\n"
        "sleep 6\n"
        "/bin/ps -A\n"
        "/redwood/bin/vol_ls ls /private/var/mobile/Library/Caches/com.redwood.m2v-shared/m2v\n"
    )
    os.chmod(rc_jobs, 0o755)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    root_t62 = OUT_DIR / "root-trial65.apfs"
    if root_t62.exists():
        root_t62.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t62),
        f"redwood={STAGE_ROOT}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t62),
        f"redwood={STAGE_ROOT}",
    ], check=True)

    now_epoch = int(time.time())
    cmdline = (
        "rd=md0 ufs=2 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        "nx789jtouch=1 touch_poll_us=2000 nx789jbuttons=1 cpus=8 bootcpu=2 "
        "dadagpu=6 dadagpu_keep=1 dadagpu_bin=0xe8 metal=1 metal_profile=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 "
        "dadacpu=3 dadacpu_khz=3000000 dadaboost=2500 dadagpu_mhz=1050 dadaboost_gpu=13 dadahot=850 dadacool=800 dadatoohot=950 dadaanyhot=1020 "
        "dadaddr=0x2000 pandora_tu_debug=nocb "
        "surf_keep_b3a8=1 adsp=1 dadawifi=4 dadawifi_swctrl=1 dadawifi_pdc=3 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_coexidle=1 dadawifi_noclkgate=1 dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_sar=30 dadawifi_credits=1 dadawifi_vcmode=5 dadawifi_settle=150 dadawifi_nonss=1 dadawifi_noidleps=1 net_trace=64 net_names=1 qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} "
        "nxlog-id=hakios-t65"
    )
    assert len(cmdline) + 96 < 1024
    print(f"CMDLINE ({len(cmdline)} B): {cmdline}")

    boot_out = OUT_DIR / "boot.img"
    shutil.copy2(TRIAL15_BOOT, boot_out)
    assert sha256_file(boot_out) == "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"

    payload_out = OUT_DIR / "nx789j-stage2-dsu-payload.bin"
    subprocess.run([
        sys.executable, str(MKPAYLOAD),
        "-o", str(payload_out),
        f"loader.efi={LOADER}",
        f"kernel={KERNEL}",
        f"ramdisk={root_t62}",
        "--cmdline", cmdline,
    ], check=True)
    trimmed_instrumented_rtlib = False
    if payload_out.stat().st_size > 95_900_000:
        inst_rtlib = STAGE_ROOT / "frameworks/Metal.framework/MTLRaytracingRuntime_instrumented.rtlib"
        if inst_rtlib.exists() or inst_rtlib.is_symlink():
            print(f"payload {payload_out.stat().st_size} B > 95900000 B -> trimming debug-only {inst_rtlib.name}")
            inst_rtlib.unlink()
            trimmed_instrumented_rtlib = True
            if root_t62.exists():
                root_t62.unlink()
            subprocess.run([
                sys.executable, str(MKAPFS),
                "-z", "--plain", "fw",
                "-o", str(root_t62),
                f"redwood={STAGE_ROOT}",
            ], check=True)
            subprocess.run([
                str(CHECK_IMAGE),
                str(root_t62),
                f"redwood={STAGE_ROOT}",
            ], check=True)
            subprocess.run([
                sys.executable, str(MKPAYLOAD),
                "-o", str(payload_out),
                f"loader.efi={LOADER}",
                f"kernel={KERNEL}",
                f"ramdisk={root_t62}",
                "--cmdline", cmdline,
            ], check=True)
    assert payload_out.stat().st_size <= 95_900_000, (
        f"payload too large for vendor_boot margin: {payload_out.stat().st_size} B"
    )
    assert payload_out.stat().st_size <= pack_nx789j_bootimg.PAYLOAD_MAX - 0x1000

    vboot_out = OUT_DIR / "vendor_boot.img"
    pack_nx789j_bootimg.pack_vendor_boot_img(payload_out, vboot_out)
    assert vboot_out.stat().st_size == 100_663_296
    (OUT_DIR / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n")

    vparts = vendor_boot.parse(vboot_out.read_bytes())
    assert vparts["ramdisk"] == payload_out.read_bytes()
    entries = parse_xnup(vparts["ramdisk"])
    assert entries["loader.efi"][1] == sha256_file(LOADER)
    assert entries["kernel"][1] == sha256_file(KERNEL)
    assert entries["ramdisk"][1] == sha256_file(root_t62)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    # Verify untouched baseline repo files AND trial-57 integrity
    assert sha256_file(USERLAND_ROOT / "etc/inject.conf") == "553a19d65133ec9655c6c876f65a0b239fb09cce1dfd546fa74f4ad6043cecf4"
    assert sha256_file(USERLAND_ROOT / "etc/rc.jobs") == "cabdb5bf73fec6dce42cb9fe2781348bbb3b3fc4b6e5c8e973e202621b762749"
    assert sha256_file(USERLAND_ROOT / "lib/libredwood26.dylib") == "ff58211072eff2a1a8fbacf924fb4aab338c51aaf54c6f8156e9df743a5f4110"
    assert (USERLAND_ROOT / "etc/var.skel").stat().st_size == 7823
    t57_vb = STAGE2 / "trial-57-input/vendor_boot.img"
    assert sha256_file(t57_vb) == EXPECTED_T57_VENDOR_BOOT_SHA256, "trial-57 vendor_boot.img tampered!"

    manifest = {
        "trial": "trial-65",
        "branch": "feat/wifi-nx789j",
        "status": "offline-built-packed-apfsck-clean (not flashed)",
        "packed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gpu_build_id": gpu_build_id.strip(),
        "trimmed_instrumented_rtlib": trimmed_instrumented_rtlib,
        "inject_conf_bytes": inject_conf.stat().st_size,
        "metallib_cache_stats": cache_stats,
        "cmdline": cmdline,
        "artifacts": {
            p.name: {"size_bytes": p.stat().st_size, "sha256": sha256_file(p)}
            for p in sorted(OUT_DIR.iterdir())
            if p.is_file() and p.name != "manifest-trial65.json"
        },
        "staging_artifacts": {
            "mach.development.bcm2837": {"size_bytes": KERNEL.stat().st_size, "sha256": sha256_file(KERNEL)},
            "RedwoodMetal": {"size_bytes": NEW_PLUGIN.stat().st_size, "sha256": plugin_sha},
            "libvulkan_freedreno.dylib": {"size_bytes": NEW_TURNIP.stat().st_size, "sha256": turnip_sha},
            "libredwood26.dylib": {"size_bytes": T59_LIB.stat().st_size, "sha256": sha256_file(T59_LIB)},
            "hotd": {"size_bytes": HOTD_BIN.stat().st_size, "sha256": sha256_file(HOTD_BIN)},
            "init_t59": {"size_bytes": init_t59_bin.stat().st_size, "sha256": sha256_file(init_t59_bin)},
        },
    }
    (OUT_DIR / "manifest-trial65.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print("=== trial-65-INPUT FILES ===")
    for p in sorted(OUT_DIR.iterdir()):
        if p.is_file():
            print(f"  {p} | {p.stat().st_size} B | {sha256_file(p)}")
    print("PACK_trial65_OK")


if __name__ == "__main__":
    main()
