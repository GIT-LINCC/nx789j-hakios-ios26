#!/usr/bin/env python3
"""Offline host audit of all .metallib files under /root/hakios-nx789j/metallib-cache using metal2vulkan::Library::from_metallib."""
import hashlib
import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path

WORK = Path("/root/hakios-nx789j/tmp_test/m2v-audit-t58")
TARGET_DIR = Path("/root/hakios-nx789j/tmp_test/m2v-audit-target")
M2V_ROOT = Path("/root/hakios-nx789j/gpu2-work/metal2vulkan")
CACHE_ROOT = Path("/root/hakios-nx789j/metallib-cache")
OUT_JSON = Path("/mnt/c/Users/lcc/.gemini/antigravity/brain/34bd6f1f-2b8e-4e03-894c-00c5059df811/scratch/metallib-audit-t58.json")

CARGO_TOML = """[package]
name = "m2v-audit-t58"
version = "0.1.0"
edition = "2021"

[dependencies]
metal2vulkan = { path = "/root/hakios-nx789j/gpu2-work/metal2vulkan/crates/metal2vulkan" }
"""

MAIN_RS = r'''use metal2vulkan::library::Library;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn read_le16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn mtlb_all_entries_have_name(s: &[u8]) -> Option<u32> {
    if s.len() < 88 || &s[..4] != b"MTLB" || s[10] > 2 {
        return None;
    }
    let fn_off = usize::try_from(read_le64(s, 24)?).ok()?;
    let fn_size = usize::try_from(read_le64(s, 32)?).ok()?;
    if fn_off < 88 || fn_off > s.len() - 4 || fn_size > s.len() - fn_off - 4 {
        return None;
    }
    let entries_end = fn_off + 4 + fn_size;
    let count = read_le32(s, fn_off)?;
    if count == 0 || (count as usize) > fn_size / 8 {
        return None;
    }
    let mut at = fn_off + 4;
    for _ in 0..count {
        if at + 8 > entries_end {
            return None;
        }
        let esz = read_le32(s, at)? as usize;
        if esz < 8 || esz > entries_end - at {
            return None;
        }
        let eend = at + esz;
        let mut pos = at + 4;
        let mut saw_name = false;
        let mut saw_endt = false;
        while pos + 4 <= eend {
            let tag = &s[pos..pos + 4];
            if tag == b"ENDT" {
                if pos + 4 != eend {
                    return None;
                }
                saw_endt = true;
                break;
            }
            if pos + 6 > eend {
                return None;
            }
            let tlen = read_le16(s, pos + 4)? as usize;
            if tlen > eend - (pos + 6) {
                return None;
            }
            if tag == b"NAME" {
                saw_name = true;
            }
            pos += 6 + tlen;
        }
        if !saw_endt || !saw_name {
            return None;
        }
        at = eend;
    }
    if at != entries_end {
        return None;
    }
    Some(count)
}

fn sha256_hex(bytes: &[u8]) -> String {
    // Simple FNV+len fallback avoided; instead emit hex via byte sum? Wait: compute SHA256 in Python wrapper.
    format!("{}", bytes.len())
}

fn extract_slice(buf: &[u8]) -> (&'static str, Option<(usize, &[u8])>) {
    if buf.len() >= 88 && &buf[..4] == b"MTLB" {
        return ("mtlb", Some((0, buf)));
    }
    if buf.len() >= 28 && buf[..4] == [0xca, 0xfe, 0xba, 0xbe] {
        let nfat = read_be32(buf, 4).unwrap_or(0) as usize;
        if nfat <= (buf.len() - 8) / 20 {
            let mut fallback: Option<(&'static str, (usize, &[u8]))> = None;
            for i in 0..nfat {
                let at = 8 + i * 20;
                let cputype = read_be32(buf, at).unwrap_or(0);
                let off = read_be32(buf, at + 8).unwrap_or(0) as usize;
                let sz = read_be32(buf, at + 12).unwrap_or(0) as usize;
                if let Some(sub) = buf.get(off..off.saturating_add(sz)) {
                    if sub.len() >= 88 && &sub[..4] == b"MTLB" {
                        if cputype == 0x0100_0017 {
                            return ("fat_air64", Some((off, sub)));
                        }
                        if fallback.is_none() {
                            fallback = Some(("fat_mtlb", (off, sub)));
                        }
                    } else if sub.len() >= 92 && sub[..4] == [0xcf, 0xfa, 0xed, 0xfe] {
                        if fallback.is_none() {
                            if let (_, Some((sub_off, s))) = extract_slice(sub) {
                                fallback = Some(("fat_macho_slice", (off + sub_off, s)));
                            }
                        }
                    }
                }
            }
            if let Some((k, s)) = fallback {
                return (k, Some(s));
            }
        }
        return ("fat_no_mtlb", None);
    }
    if buf.len() >= 92 && buf[..4] == [0xcf, 0xfa, 0xed, 0xfe] {
        let mut best: Option<(u32, usize, &[u8])> = None;
        let mut off = 0usize;
        while off + 92 <= buf.len() {
            if &buf[off..off + 5] == b"MTLB\x01" {
                if let Some(ts64) = read_le64(buf, off + 16) {
                    if let Ok(ts) = usize::try_from(ts64) {
                        if ts >= 88 && ts <= buf.len() - off {
                            let cand = &buf[off..off + ts];
                            if let Some(fn_cnt) = mtlb_all_entries_have_name(cand) {
                                let better = match best {
                                    None => true,
                                    Some((bc, _, bs)) => fn_cnt > bc || (fn_cnt == bc && ts > bs.len()),
                                };
                                if better {
                                    best = Some((fn_cnt, off, cand));
                                }
                            }
                            off += ts;
                            continue;
                        }
                    }
                }
            }
            off += 1;
        }
        if let Some((_, best_off, best_slice)) = best {
            return ("agx_macho_slice", Some((best_off, best_slice)));
        }
        return ("agx_macho_no_unspecialized_mtlb", None);
    }
    ("other", None)
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("metallib") {
            out.push(p);
        }
    }
}

fn main() {
    let root_str = env::args().nth(1).expect("usage: m2v-audit-t58 <metallib-cache>");
    let root = Path::new(&root_str);
    let mut files = Vec::new();
    collect(root, &mut files);
    files.sort();
    for p in files {
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().into_owned();
        let Ok(data) = fs::read(&p) else {
            println!("ERR\tread\t0\t0\t0\tio_error\t{rel}");
            continue;
        };
        let (kind, slice_opt) = extract_slice(&data);
        let Some((slice_off, slice)) = slice_opt else {
            println!("NO_SLICE\t{kind}\t{}\t0\t0\t0\t{rel}", data.len());
            continue;
        };
        let _ = sha256_hex(slice);
        match Library::from_metallib(slice) {
            Ok(lib) => println!("OK\t{kind}\t{}\t{slice_off}\t{}\t{}\t{rel}", data.len(), slice.len(), lib.len()),
            Err(err) => {
                let msg = format!("{err:?}").replace('\t', " ").replace('\n', " ");
                println!("ERR\t{kind}\t{}\t{slice_off}\t{}\t{msg}\t{rel}", data.len(), slice.len());
            }
        }
    }
}
'''


def main():
    (WORK / "src").mkdir(parents=True, exist_ok=True)
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    (WORK / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    shutil.copy2(M2V_ROOT / "Cargo.lock", WORK / "Cargo.lock")
    (WORK / "src/main.rs").write_text(MAIN_RS, encoding="utf-8")

    env = os.environ.copy()
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + ":/opt/unixnu-linux/llvm/bin:" + env.get("PATH", "")
    env["CARGO_TARGET_DIR"] = str(TARGET_DIR)

    subprocess.run([
        "cargo", "+nightly", "build", "--release", "--offline",
        "--manifest-path", str(WORK / "Cargo.toml"),
    ], env=env, check=True)

    res = subprocess.run([
        str(TARGET_DIR / "release/m2v-audit-t58"),
        str(CACHE_ROOT),
    ], env=env, capture_output=True, text=True, check=True)

    status_counts = Counter()
    container_counts = Counter()
    ok_container_counts = Counter()
    total_funcs = 0
    total_raw_bytes = 0
    total_slice_bytes = 0
    errors = []
    no_slice = []
    targets = {
        "NTKKaleidoscopeShaders.metallib": [],
        "NUNICalliopeShadersCompanion.metallib": [],
        "ShutterLiquid.metallib": [],
    }
    unique_slice_hashes = {}
    dup_saved_bytes = 0

    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        status, kind, flen_s, soff_s, slen_s, extra, rel = line.split("\t", 6)
        flen, soff, slen = int(flen_s), int(soff_s), int(slen_s)
        status_counts[status] += 1
        container_counts[kind] += 1
        total_raw_bytes += flen
        if status == "OK":
            ok_container_counts[kind] += 1
            funcs = int(extra)
            total_funcs += funcs
            total_slice_bytes += slen
            d = (CACHE_ROOT / rel).read_bytes()
            sl = d[soff:soff + slen]
            assert sl[:4] == b"MTLB"
            h = hashlib.sha256(sl).hexdigest()
            if h in unique_slice_hashes:
                dup_saved_bytes += slen
            else:
                unique_slice_hashes[h] = rel
            bname = Path(rel).name
            if bname in targets:
                targets[bname].append({
                    "rel_path": rel,
                    "container": kind,
                    "raw_bytes": flen,
                    "slice_offset": soff,
                    "slice_bytes": slen,
                    "functions": funcs,
                    "status": "ok",
                })
        elif status == "NO_SLICE":
            no_slice.append({"rel_path": rel, "container": kind, "raw_bytes": flen})
        else:
            errors.append({"rel_path": rel, "container": kind, "raw_bytes": flen, "slice_offset": soff, "slice_bytes": slen, "error": extra})

    assert status_counts["ERR"] == 0, f"unexpected parse errors: {errors}"
    for key, entries in targets.items():
        assert entries and all(e["status"] == "ok" and e["functions"] > 0 for e in entries), (
            f"target audit failed for {key}: {entries}"
        )

    report = {
        "cache_root": str(CACHE_ROOT),
        "total_files": sum(status_counts.values()),
        "status_counts": dict(status_counts),
        "container_counts": dict(container_counts),
        "ok_container_counts": dict(ok_container_counts),
        "total_functions_parsed": total_funcs,
        "total_raw_bytes": total_raw_bytes,
        "total_slice_bytes": total_slice_bytes,
        "unique_slice_count": len(unique_slice_hashes),
        "duplicate_slice_bytes_all_cache": dup_saved_bytes,
        "key_poster_targets": targets,
        "no_slice_files": no_slice,
        "parse_errors": errors,
    }
    OUT_JSON.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"AUDIT_OK files={report['total_files']} ok={status_counts['OK']} agx_macho_slice={ok_container_counts['agx_macho_slice']} no_slice={status_counts['NO_SLICE']} funcs={total_funcs} errors={status_counts['ERR']}")


if __name__ == "__main__":
    main()
