import os, subprocess, shutil, hashlib

env = os.environ.copy()
env["PATH"] = "/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

build = "/root/hakios-nx789j/gpu2-work/build-turnip-ios"
out = "/root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib"
built = f"{build}/src/freedreno/vulkan/libvulkan_freedreno.dylib"

for f in [f"{build}/src/freedreno/fdl/libfreedreno_layout.a", built]:
    if os.path.exists(f):
        os.remove(f)

print("=== 1. Building with Apple toolchain in PATH ===")
subprocess.run(["ninja", "-C", build, "src/freedreno/vulkan/libvulkan_freedreno.dylib"], env=env, check=True)

print("=== 2. Checking old vs new otool -L and codesign ===")
print("OLD:")
subprocess.run(["otool", "-L", out], env=env, check=True)
print("NEW (pre-install):")
subprocess.run(["otool", "-L", built], env=env, check=True)

# Check install_name and ldid/codesign
old_id = subprocess.check_output(["otool", "-D", out], env=env).decode().splitlines()[-1].strip()
print("OLD install_name:", old_id)

# Backup trial-52 out-turnip just in case
bak = "/root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib.t52.bak"
if not os.path.exists(bak):
    shutil.copy2(out, bak)

shutil.copy2(built, out)
subprocess.run(["install_name_tool", "-id", old_id, out], env=env, check=True)

# Check how old was signed (codesign or ldid)
ldid = shutil.which("ldid", path=env["PATH"] + ":/usr/local/bin:/usr/bin")
codesign = shutil.which("codesign", path=env["PATH"])
print(f"ldid={ldid} codesign={codesign}")
if ldid:
    subprocess.run([ldid, "-S", out], env=env, check=True)
elif codesign:
    subprocess.run([codesign, "-s", "-", "-f", out], env=env, check=True)
else:
    # check if /root/hakios-nx789j has ldid or sign script
    r = subprocess.run(["which", "rcodesign"], env=env, capture_output=True, text=True)
    print("rcodesign:", r.stdout.strip())

# Verify undefined symbols / Mach-O header / sha256
print("=== 3. Verify final out-turnip ===")
subprocess.run(["otool", "-L", out], env=env, check=True)
sz = os.path.getsize(out)
h = hashlib.sha256(open(out, "rb").read()).hexdigest()
print(f"FINAL: {out} size={sz} sha256={h}")
# Verify fdl6_view_init is present!
nm = subprocess.check_output(["nm", "-m", out], env=env, text=True, errors="ignore")
has_fdl = any("fdl6_view_init" in l and "undefined" not in l for l in nm.splitlines())
print(f"has defined fdl6_view_init: {has_fdl}")
assert has_fdl, "ERROR: fdl6_view_init missing from libvulkan_freedreno.dylib!"
