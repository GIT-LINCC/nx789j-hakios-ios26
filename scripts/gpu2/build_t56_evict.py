import hashlib, os, pathlib, shutil, subprocess

root = pathlib.Path("/root/hakios-nx789j/gpu2-work")
env = os.environ.copy()
env["PATH"] = "/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

# --- 1. Patch tu_knl_darwin_redwood.h ---
rw_h = root / "mesa/src/freedreno/vulkan/tu_knl_darwin_redwood.h"
s = rw_h.read_text()

old_note = """extern "C" __attribute__((visibility("default"))) void
tu_darwin_note_surface(uint32_t id, const void *base, uint64_t bytes)
{
   if (!id || !base)
      return;
   pthread_mutex_lock(&rw.lock);
   unsigned free_at = rw.surface_next % ARRAY_SIZE(rw.surfaces);
   for (unsigned i = 0; i < ARRAY_SIZE(rw.surfaces); i++)
      if (rw.surfaces[i].base == (uint64_t)(uintptr_t)base) {
         free_at = i;
         break;
      }
   rw.surfaces[free_at].id = id;
   rw.surfaces[free_at].base = (uint64_t)(uintptr_t)base;
   rw.surfaces[free_at].bytes = bytes;
   if (free_at == rw.surface_next % ARRAY_SIZE(rw.surfaces))
      rw.surface_next++;
   pthread_mutex_unlock(&rw.lock);
}"""

new_note = """extern "C" __attribute__((visibility("default"))) void
tu_darwin_note_surface(uint32_t id, const void *base, uint64_t bytes)
{
   if (!base)
      return;
   const uint64_t addr = (uint64_t)(uintptr_t)base;
   const uint64_t span = bytes ? bytes : 1;
   const uint64_t end = addr + span;
   pthread_mutex_lock(&rw.lock);
   /* Evict any stale IOSurface entry overlapping [addr, addr + span).
    * id == 0 or 0xffffffffu is an explicit eviction (on surface release or non-surface Shmem no-copy buffer). */
   for (unsigned i = 0; i < ARRAY_SIZE(rw.surfaces); i++) {
      if (!rw.surfaces[i].id)
         continue;
      const uint64_t sb = rw.surfaces[i].base;
      const uint64_t se = sb + (rw.surfaces[i].bytes ? rw.surfaces[i].bytes : 1);
      if (addr < se && sb < end) {
         rw.surfaces[i].id = 0;
         rw.surfaces[i].base = 0;
         rw.surfaces[i].bytes = 0;
      }
   }
   if (id && id != 0xffffffffu) {
      unsigned free_at = rw.surface_next % ARRAY_SIZE(rw.surfaces);
      for (unsigned i = 0; i < ARRAY_SIZE(rw.surfaces); i++) {
         if (!rw.surfaces[i].id) {
            free_at = i;
            break;
         }
      }
      rw.surfaces[free_at].id = id;
      rw.surfaces[free_at].base = addr;
      rw.surfaces[free_at].bytes = bytes;
      if (free_at == rw.surface_next % ARRAY_SIZE(rw.surfaces))
         rw.surface_next++;
   }
   pthread_mutex_unlock(&rw.lock);
}"""

old_match = """      for (unsigned i = 0; i < ARRAY_SIZE(rw.surfaces); i++)
         if (rw.surfaces[i].id && rw.surfaces[i].base == a->address && a->bytes <= rw.surfaces[i].bytes + 4095)
            id = rw.surfaces[i].id;"""

new_match = """      for (unsigned i = 0; i < ARRAY_SIZE(rw.surfaces); i++)
         if (rw.surfaces[i].id && rw.surfaces[i].base == a->address &&
             a->bytes + 16384 >= rw.surfaces[i].bytes &&
             a->bytes <= rw.surfaces[i].bytes + 16384)
            id = rw.surfaces[i].id;"""

assert s.count(old_note) == 1, f"old_note count={s.count(old_note)}"
assert s.count(old_match) == 1, f"old_match count={s.count(old_match)}"
rw_h.write_text(s.replace(old_note, new_note).replace(old_match, new_match))
print("PATCHED tu_knl_darwin_redwood.h")

# --- 2. Patch adrenometal/NativeBridgeMetalFrontend.mm ---
fe = root / "adrenometal/NativeBridgeMetalFrontend.mm"
fs = fe.read_text()

old_rel = """static void releaseSurface(void *context,void *,uint64_t) {DetailSpan timing(7,(uintptr_t)context);gSurfaceImportsReleased++;CFRelease((IOSurfaceRef)context);}"""
new_rel = """static void releaseSurface(void *context,void *pointer,uint64_t length) {DetailSpan timing(7,(uintptr_t)context);gSurfaceImportsReleased++;if(gSurfaceNote && pointer)gSurfaceNote(0,pointer,length);CFRelease((IOSurfaceRef)context);}"""

old_fail = """ if(!handle){CFRelease(surface);NBLOG(@"native-metal: surface import refused: %@",lastError());return nil;}"""
new_fail = """ if(!handle){if(gSurfaceNote)gSurfaceNote(0,base,bytes);CFRelease(surface);NBLOG(@"native-metal: surface import refused: %@",lastError());return nil;}"""

old_nocopy = """- (id<MTLBuffer>)newBufferWithBytesNoCopy:(void *)pointer length:(NSUInteger)length options:(MTLResourceOptions)options deallocator:(void (^)(void *,NSUInteger))deallocator {
 void *context=deallocator?(__bridge_retained void *)[deallocator copy]:nullptr;"""
new_nocopy = """- (id<MTLBuffer>)newBufferWithBytesNoCopy:(void *)pointer length:(NSUInteger)length options:(MTLResourceOptions)options deallocator:(void (^)(void *,NSUInteger))deallocator {
 if(gSurfaceNote && pointer)gSurfaceNote(0,pointer,(uint64_t)length);
 void *context=deallocator?(__bridge_retained void *)[deallocator copy]:nullptr;"""

assert fs.count(old_rel) == 1, f"old_rel count={fs.count(old_rel)}"
assert fs.count(old_fail) == 1, f"old_fail count={fs.count(old_fail)}"
assert fs.count(old_nocopy) == 1, f"old_nocopy count={fs.count(old_nocopy)}"
fe.write_text(fs.replace(old_rel, new_rel).replace(old_fail, new_fail).replace(old_nocopy, new_nocopy))
print("PATCHED NativeBridgeMetalFrontend.mm")

# --- 3. Rebuild Turnip ---
build_tu = root / "build-turnip-ios"
built_tu = build_tu / "src/freedreno/vulkan/libvulkan_freedreno.dylib"
out_tu = root / "out-turnip/libvulkan_freedreno.dylib"
subprocess.run(["ninja", "-C", str(build_tu), "src/freedreno/vulkan/libvulkan_freedreno.dylib"], env=env, check=True)
shutil.copy2(built_tu, out_tu)
subprocess.run(["install_name_tool", "-id", "/usr/lib/libvulkan_freedreno.dylib", str(out_tu)], env=env, check=True)
subprocess.run(["strip", "-x", str(out_tu)], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", str(out_tu)], env=env, check=True)
d_tu = out_tu.read_bytes()
print(f"TURNIP_T56_OK size={len(d_tu)} sha256={hashlib.sha256(d_tu).hexdigest()}")

# --- 4. Rebuild RedwoodMetal plugin ---
nm = root / "adrenometal"
b = root / "build-plugin"
bundle = root / "out-plugin/RedwoodMetal.bundle"
compat_h = b / "gen/metal_sdk_compat.h"
plugin_mm = b / "RedwoodMetalPlugin.mm"
ios_cxx = str(root / "bin/ios-clang++")
bridge = str(root / "out-bridge/libnative_metal_bridge.a")
out_pl = bundle / "RedwoodMetal"

subprocess.run([
    ios_cxx, "-O2", "-g", "-fstack-protector-strong", "-std=c++17", "-fobjc-arc",
    "-Wno-deprecated-declarations", "-bundle",
    "-include", str(compat_h),
    "-I", str(nm), "-I", str(root / "adreno740"), "-I", str(root / "mesa/include"),
    "-x", "objective-c++",
    str(plugin_mm),
    str(fe),
    "-x", "none",
    bridge,
    "-Wl,-dead_strip", "-lobjc", "-lz",
    "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface", "-framework", "CoreFoundation",
    "-o", str(out_pl),
], env=env, check=True)
subprocess.run(["strip", "-x", str(out_pl)], env=env, check=True)
subprocess.run(["codesign", "-s", "-", "-f", str(out_pl)], env=env, check=True)
d_pl = out_pl.read_bytes()
print(f"PLUGIN_T56_OK size={len(d_pl)} sha256={hashlib.sha256(d_pl).hexdigest()}")
