#!/usr/bin/env python3
"""Apply Stage 3 targeted optimizations to metal2vulkan (iOS 64 MiB shader cache cap + Rounded fallback)."""
import subprocess
from pathlib import Path

M2V = Path("/root/hakios-nx789j/gpu2-work/metal2vulkan")


def replace_once(path: Path, old: str, new: str, tag: str) -> None:
    text = path.read_text(encoding="utf-8")
    cnt = text.count(old)
    assert cnt == 1, f"{tag} in {path}: expected 1 match, got {cnt}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def main() -> None:
    # Make sure we start cleanly from baseline/trial-56 on nx789j-perf-t58
    subprocess.run(["git", "-C", str(M2V), "checkout", "-B", "nx789j-perf-t58", "baseline/trial-56"], check=True)

    sc_mod = M2V / "crates/metal2vulkan-runtime/src/shader_cache/mod.rs"
    replace_once(
        sc_mod,
        """impl Default for ShaderCacheOptions {
    fn default() -> ShaderCacheOptions {
        ShaderCacheOptions {
            directory: None,
            capacity: DEFAULT_CAPACITY,
            memory_capacity: DEFAULT_MEMORY_CAPACITY,
        }
    }
}""",
        """/// Effective directory cap: honors `M2V_SHADER_CACHE_MB` (1..=16384 MiB),
/// otherwise defaults to 64 MiB on iOS to protect `/private/var` headroom.
fn default_directory_capacity() -> u64 {
    if let Ok(val) = std::env::var("M2V_SHADER_CACHE_MB") {
        if let Ok(mb) = val.trim().parse::<u64>() {
            if (1..=16384).contains(&mb) {
                return mb << 20;
            }
        }
    }
    if cfg!(target_os = "ios") {
        64 << 20
    } else {
        DEFAULT_CAPACITY
    }
}

impl Default for ShaderCacheOptions {
    fn default() -> ShaderCacheOptions {
        ShaderCacheOptions {
            directory: None,
            capacity: default_directory_capacity(),
            memory_capacity: DEFAULT_MEMORY_CAPACITY,
        }
    }
}""",
        "shader_cache_default_cap",
    )

    blend_rs = M2V / "crates/metal2vulkan/src/lower/arith/extended_range/blend.rs"
    replace_once(
        blend_rs,
        """        let b = planned_for(eq, (channels == 4, Family::HalfFloat), written, math)?;
        let b = Blend {
            negates_one_minus: channels > 1 && math == BlendMath::Fast,
            measured: math == BlendMath::Fast && !b.masked && measured_state(eq, &MEASURED_SIXTEEN),
            ..b
        };""",
        """        let b = match planned_for(eq, (channels == 4, Family::HalfFloat), written, math) {
            Ok(b) => b,
            Err(_) if math == BlendMath::Fast => {
                planned_for(eq, (channels == 4, Family::HalfFloat), written, BlendMath::Rounded)?
            }
            Err(e) => return Err(e),
        };
        let b = Blend {
            negates_one_minus: channels > 1 && b.math == BlendMath::Fast,
            measured: b.math == BlendMath::Fast && !b.masked && measured_state(eq, &MEASURED_SIXTEEN),
            ..b
        };""",
        "blend_half_float_rounded_fallback",
    )

    subprocess.run(["git", "-C", str(M2V), "add", "-u"], check=True)
    subprocess.run([
        "git", "-C", str(M2V),
        "-c", "user.name=hakios", "-c", "user.email=hakios@local",
        "commit", "-m", "perf(ios): cap iOS shader cache to 64 MiB and fall back single-channel half_float blends to Rounded",
    ], check=True)
    print("PATCH_M2V_T58_OK")


if __name__ == "__main__":
    main()
