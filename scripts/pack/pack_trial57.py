#!/usr/bin/env python3
"""Pack NX789J stage2 trial-57: Dual-CDC high-speed USB + /dev/redwood-usb + /redwood/bin/hotd + writable /redwood/lib & /redwood/bin overlay."""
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
T57_LIB = STAGE2 / "trial-57-staging/libredwood26.dylib"
T51_SINK = STAGE2 / "trial-51-staging/pandora_sink"
HOTD_BIN = STAGE2 / "trial-57-staging/hotd"
FW_DIR = STAGE2 / "trial-26-staging/fw"
OUT_DIR = STAGE2 / "trial-57-input"
NEW_TURNIP = Path("/root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib")
NEW_PLUGIN = Path("/root/hakios-nx789j/gpu2-work/out-plugin/RedwoodMetal.bundle/RedwoodMetal")
STAGE_ROOT = Path("/tmp/stage2_trial57_root")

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


def extract_mtlb_payload(mf: Path):
    data = mf.read_bytes()
    head = data[:4]
    if head == b"MTLB":
        return data, "mtlb"
    if head == b"\xcf\xfa\xed\xfe":
        return None, "agx_macho"
    if head == b"\xca\xfe\xba\xbe":
        magic, nfat = struct.unpack_from(">II", data, 0)
        assert magic == 0xCAFEBABE, f"unexpected fat magic: {magic:#x}"
        for i in range(nfat):
            cputype, cpusubtype, offset, size, align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if data[offset:offset + 4] == b"MTLB":
                return data[offset:offset + size], f"fat_slice_{i}_cpu_{cputype:#x}"
        raise AssertionError(f"fat metallib without MTLB slice: {mf}")
    return None, f"other_{head.hex()}"


def build_init_t57() -> Path:
    init_c_src = (USERLAND_DIR / "src/init.c").read_text()
    assert "char conf[4096];" in init_c_src, "expected char conf[4096]; in src/init.c"

    # 1. Replace /redwood bind_dir with writable ramfs overlay (/redwood/lib, /redwood/lib/RedwoodMetal.bundle, /redwood/bin)
    old_bind = '\tcheck(bind_dir("/private/preboot/redwood", "/redwood"), "this image back on /redwood");'
    hot_helper = """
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

static int
mount_redwood_hot_overlay(void)
{
\tif (mount("ramfs", "/redwood", 0, NULL) != 0) {
\t\treturn bind_dir("/private/preboot/redwood", "/redwood");
\t}
\t/* Symlink top-level read-only subtrees, except lib/ and bin/ which become writable ramfs dirs */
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

    anchor_before_fn = "static void\ncheck(int ok, const char *what)"
    assert init_c_src.count(old_bind) == 1, "old_bind mismatch"
    assert init_c_src.count(anchor_before_fn) == 1, "anchor_before_fn mismatch"
    init_c_src = init_c_src.replace(
        "static void\nmount_cryptex(",
        hot_helper + "\nstatic void\nmount_cryptex(",
        1,
    )
    init_c_src = init_c_src.replace(
        old_bind,
        '\tcheck(mount_redwood_hot_overlay(), "writable ramfs hot-overlay on /redwood (lib/bin)");',
        1,
    )

    # 2. Bind frameworks & LaunchDaemons (same as trial-56)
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

    init_t57_c = Path("/tmp/init_t57.c")
    init_t57_bin = Path("/tmp/init_t57")
    init_t57_c.write_text(init_c_src.replace(needle, patch, 1))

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
        "-o", str(init_t57_bin),
        str(init_t57_c), "obj/mini.o", "obj/start.o",
    ], cwd=USERLAND_DIR, env=env, check=True)
    subprocess.run(["codesign", "-f", "-s", "-", str(init_t57_bin)], env=env, check=True)
    subprocess.run(["codesign", "-v", str(init_t57_bin)], env=env, check=True)
    os.chmod(init_t57_bin, 0o755)
    print(f"built {init_t57_bin}: {init_t57_bin.stat().st_size} B (sha256={sha256_file(init_t57_bin)})")
    return init_t57_bin


def stage_frameworks():
    fw_base = STAGE_ROOT / "frameworks"
    fw_base.mkdir(parents=True, exist_ok=True)
    os.chmod(fw_base, 0o755)

    for name, sys_rel in FRAMEWORK_OVERLAYS:
        src_rootfs = ROOTFS_DIR / sys_rel
        assert src_rootfs.is_dir(), f"missing rootfs framework dir: {src_rootfs}"
        dst = fw_base / name
        shutil.copytree(src_rootfs, dst, symlinks=True, dirs_exist_ok=True)
        chosen = {}
        for src_dir in (METALLIB_CACHE / sys_rel, CRYPTEX_DIR / sys_rel):
            if src_dir.is_dir():
                for mf in sorted(src_dir.rglob("*.metallib")):
                    if name == "Metal.framework" and mf.name == "MTLBVHBuilder.metallib":
                        continue
                    rel_mf = mf.relative_to(src_dir)
                    payload, _ = extract_mtlb_payload(mf)
                    if payload is None:
                        continue
                    assert payload[:4] == b"MTLB"
                    target_mf = dst / rel_mf
                    target_mf.parent.mkdir(parents=True, exist_ok=True)
                    os.chmod(target_mf.parent, 0o755)
                    target_mf.write_bytes(payload)
                    os.chmod(target_mf, 0o644)
                    chosen[str(rel_mf)] = len(payload)
        assert chosen, f"no valid MTLB .metallib found for {sys_rel}"
        os.chmod(dst, 0o755)
    print(f"staged {len(FRAMEWORK_OVERLAYS)} framework metallib overlays")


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
    total_bytes = 0
    found_ui = set()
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
        payload, _ = extract_mtlb_payload(mf)
        if payload is None or payload[:4] != b"MTLB":
            continue
        is_ui_keep = any(fw in rel.parts for fw in keep_ui_frameworks)
        if len(payload) > max_file_bytes and not is_ui_keep:
            continue
        for fw in keep_ui_frameworks:
            if fw in rel.parts:
                found_ui.add(fw)
        dst = dst_root / rel
        # Ensure all newly created parent directories under dst_root have 0755 permissions
        cur_p = dst_root
        for part in rel.parts[:-1]:
            cur_p = cur_p / part
            if not cur_p.exists():
                cur_p.mkdir(exist_ok=True)
            os.chmod(cur_p, 0o755)
        dst.write_bytes(payload)
        os.chmod(dst, 0o644)
        staged += 1
        total_bytes += len(payload)

    missing_ui = sorted(keep_ui_frameworks - found_ui)
    assert not missing_ui, f"missing expected UI framework metallibs in cache: {missing_ui}"
    print(f"staged /redwood/metallib-cache: {staged} MTLB files, {total_bytes / (1024*1024):.2f} MiB raw (limit={max_file_bytes} B)")


def main():
    for req in (
        GPU2_DIR / "RedwoodMetal.bundle/RedwoodMetal",
        GPU2_DIR / "RedwoodMetal.bundle/libvulkan_freedreno.dylib",
        GPU2_DIR / "RedwoodMetal.bundle/Info.plist",
        GPU2_DIR / "NativeAdrenoMetal.clients",
        GPU2_DIR / "vktest",
        GPU2_DIR / "mtltest",
        T57_LIB,
        T51_SINK,
        HOTD_BIN,
        NEW_TURNIP,
        NEW_PLUGIN,
    ):
        assert req.is_file(), f"missing artifact: {req}"
    assert sha256_file(KERNEL) == "d863579e94de5022e915ee06277478ee4251d5e40284e5e15701c2eb70c94ff0", (
        f"unexpected kernel sha256: {sha256_file(KERNEL)}"
    )

    init_t57_bin = build_init_t57()

    if STAGE_ROOT.exists():
        shutil.rmtree(STAGE_ROOT)
    shutil.copytree(USERLAND_ROOT, STAGE_ROOT, symlinks=True)

    init_dst = STAGE_ROOT / "sbin/init"
    shutil.copy2(init_t57_bin, init_dst)
    os.chmod(init_dst, 0o755)
    stage_frameworks()
    stage_metallib_cache()

    lib_dst = STAGE_ROOT / "lib/libredwood26.dylib"
    shutil.copy2(T57_LIB, lib_dst)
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
    print(f"staged Turnip ({NEW_TURNIP.stat().st_size} B, sha256={sha256_file(NEW_TURNIP)})")
    print(f"staged RedwoodMetal ({NEW_PLUGIN.stat().st_size} B, sha256={sha256_file(NEW_PLUGIN)})")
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
        "Photos PhotosUIService MobileSlideShow MobileCal MobileSafari Maps MobileNotes "
        "com.apple.WebKit.WebContent com.apple.WebKit.GPU com.apple.WebKit.Networking "
        "Weather Calculator Reminders Contacts Files MobileTimer Passbook Passwords Compass Measure VoiceMemos assetsd remindd\n"
    )
    inject_conf = STAGE_ROOT / "etc/inject.conf"
    inject_conf.write_text(inject_text)
    os.chmod(inject_conf, 0o644)
    print(f"inject.conf size={inject_conf.stat().st_size} B")
    assert inject_conf.stat().st_size < 1024

    ld_dir = STAGE_ROOT / "LaunchDaemons"
    # Stage com.apple.remindd.plist from rootfs before silencing Apple daemons
    remindd_src = ROOTFS_DIR / "System/Library/LaunchDaemons/com.apple.remindd.plist"
    assert remindd_src.is_file(), f"missing remindd plist: {remindd_src}"
    remindd_dst = ld_dir / "com.apple.remindd.plist"
    shutil.copy2(remindd_src, remindd_dst)
    os.chmod(remindd_dst, 0o644)
    print(f"staged LaunchDaemons/com.apple.remindd.plist ({remindd_dst.stat().st_size} B)")

    # Install com.redwood.hotd.plist (KeepAlive daemon on /dev/redwood-usb)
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
    root_t57 = OUT_DIR / "root-trial57.apfs"
    if root_t57.exists():
        root_t57.unlink()
    subprocess.run([
        sys.executable, str(MKAPFS),
        "-z", "--plain", "fw",
        "-o", str(root_t57),
        f"redwood={STAGE_ROOT}",
    ], check=True)
    subprocess.run([
        str(CHECK_IMAGE),
        str(root_t57),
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
        "surf_keep_b3a8=1 qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch={now_epoch} "
        "stacks=backboardd swaplog=0 sample=0 "
        "nxlog-id=hakios-stage2-trial57"
    )
    assert len(cmdline) + 64 < 1024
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
        f"ramdisk={root_t57}",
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
    assert entries["ramdisk"][1] == sha256_file(root_t57)
    assert entries["cmdline"][2] == cmdline.encode() + b"\0"

    # Verify untouched baseline repo files
    assert sha256_file(USERLAND_ROOT / "etc/inject.conf") == "553a19d65133ec9655c6c876f65a0b239fb09cce1dfd546fa74f4ad6043cecf4"
    assert sha256_file(USERLAND_ROOT / "etc/rc.jobs") == "cabdb5bf73fec6dce42cb9fe2781348bbb3b3fc4b6e5c8e973e202621b762749"
    assert sha256_file(USERLAND_ROOT / "lib/libredwood26.dylib") == "ff58211072eff2a1a8fbacf924fb4aab338c51aaf54c6f8156e9df743a5f4110"
    assert (USERLAND_ROOT / "etc/var.skel").stat().st_size == 7823

    print("=== trial-57-INPUT FILES ===")
    for p in sorted(OUT_DIR.iterdir()):
        if p.is_file():
            print(f"  {p} | {p.stat().st_size} B | {sha256_file(p)}")
    print("PACK_trial57_OK")


if __name__ == "__main__":
    main()
