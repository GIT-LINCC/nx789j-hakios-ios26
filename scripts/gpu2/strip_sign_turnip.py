import os, subprocess, hashlib

env = os.environ.copy()
env["PATH"] = "/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

out = "/root/hakios-nx789j/gpu2-work/out-turnip/libvulkan_freedreno.dylib"
bak = out + ".t52.bak"

subprocess.run(["strip", "-x", out], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", out], env=env, check=True)

for p in [bak, out]:
    sz = os.path.getsize(p)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    cs = subprocess.check_output(["otool", "-l", p], env=env, text=True)
    sig_lines = []
    lines = cs.splitlines()
    for i, l in enumerate(lines):
        if "LC_CODE_SIGNATURE" in l:
            sig_lines = lines[i:i+4]
            break
    print(f"{os.path.basename(p)}: size={sz} sha256={h}")
    for sl in sig_lines:
        print(" ", sl.strip())
