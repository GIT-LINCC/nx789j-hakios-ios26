#!/usr/bin/env bash
set -euo pipefail
GAMES=/root/hakios-nx789j-gpu/games
STAGED="$GAMES/staged"
CODESIGN=/root/hakios-nx789j/host-bin/codesign
OTOOL=/opt/unixnu-linux/CommandLineTools/usr/bin/otool

rm -rf "$STAGED"
mkdir -p "$STAGED/id1"

# 1. Extract LibreQuake BSD-3-Clause pak0.pak & assets
rm -rf "$GAMES/tmp_lq"
unzip -q "$GAMES/LibreQuake-v0.09-lite.zip" -d "$GAMES/tmp_lq"
cp -a "$GAMES/tmp_lq/lite/id1/"* "$STAGED/id1/"
rm -rf "$GAMES/tmp_lq"
echo "LibreQuake id1 staged:"
ls -lh "$STAGED/id1/pak0.pak"

# Create automated vkQuake high-load visual autoexec.cfg (auto-loaded by vkQuake 1.37.0)
cat > "$STAGED/id1/autoexec.cfg" <<'EOF'
vid_vsync 0
cl_maxfps 144
r_particles 2
r_shadows 1
r_wateralpha 0.65
r_dynamic 1
gl_texture_anisotropy 16
r_scale 1
showfps 1
EOF

# Create automated vkQuake high-load timedemo benchmark config (run via console: exec bench_gpu.cfg)
cat > "$STAGED/id1/bench_gpu.cfg" <<'EOF'
vid_vsync 0
cl_maxfps 0
r_particles 2
r_shadows 1
r_wateralpha 0.65
r_dynamic 1
gl_texture_anisotropy 16
r_scale 1
showfps 1
timedemo demo1
EOF

# 2. Extract and ad-hoc re-sign vkQuake.app
rm -rf "$GAMES/tmp_vkq"
unzip -q "$GAMES/vkQuake-1.2.3-iOS.ipa" -d "$GAMES/tmp_vkq"
cp -a "$GAMES/tmp_vkq/Payload/vkQuake.app" "$STAGED/vkQuake.app"
rm -rf "$GAMES/tmp_vkq"
rm -rf "$STAGED/vkQuake.app/_CodeSignature" "$STAGED/vkQuake.app/embedded.mobileprovision"
mkdir -p "$STAGED/vkQuake.app/id1"
cp -f "$STAGED/id1/pak0.pak" "$STAGED/vkQuake.app/id1/pak0.pak"
cp -f "$STAGED/id1/autoexec.cfg" "$STAGED/vkQuake.app/id1/autoexec.cfg"
cp -f "$STAGED/id1/bench_gpu.cfg" "$STAGED/vkQuake.app/id1/bench_gpu.cfg"
"$CODESIGN" -s - -f --identifier com.redwood.vkQuake "$STAGED/vkQuake.app/vkQuake"
"$CODESIGN" -v "$STAGED/vkQuake.app/vkQuake"
file "$STAGED/vkQuake.app/vkQuake"
echo "vkQuake deps:"
"$OTOOL" -L "$STAGED/vkQuake.app/vkQuake"

# 3. Extract and ad-hoc re-sign Quake3e.app
rm -rf "$GAMES/tmp_q3"
unzip -q "$GAMES/Quake3e-1.1.3-iOS.ipa" -d "$GAMES/tmp_q3"
cp -a "$GAMES/tmp_q3/Payload/Quake3e.app" "$STAGED/Quake3e.app"
rm -rf "$GAMES/tmp_q3"
rm -rf "$STAGED/Quake3e.app/_CodeSignature" "$STAGED/Quake3e.app/embedded.mobileprovision"
"$CODESIGN" -s - -f --identifier com.redwood.Quake3e "$STAGED/Quake3e.app/Quake3e"
"$CODESIGN" -v "$STAGED/Quake3e.app/Quake3e"
file "$STAGED/Quake3e.app/Quake3e"
echo "Quake3e deps:"
"$OTOOL" -L "$STAGED/Quake3e.app/Quake3e"

echo "=== STAGED OPEN-SOURCE GAMES SUMMARY ==="
du -sh "$STAGED/vkQuake.app" "$STAGED/Quake3e.app" "$STAGED/id1"
sha256sum "$STAGED/vkQuake.app/vkQuake" "$STAGED/Quake3e.app/Quake3e" "$STAGED/id1/pak0.pak"
echo "STAGE_OPEN_GAMES_OK"
