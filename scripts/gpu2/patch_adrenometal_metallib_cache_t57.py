#!/usr/bin/env python3
"""Add /redwood/metallib-cache fallback to AdrenoMetal NativeBridgeMetalFrontend.mm and rebuild RedwoodMetal."""
import hashlib
import os
import pathlib
import subprocess

root = pathlib.Path("/root/hakios-nx789j/gpu2-work")
fe = root / "adrenometal/NativeBridgeMetalFrontend.mm"
s = fe.read_text()

old_block = """- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSData *bytes=path?[NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:error]:nil;
 if(!bytes){if(path)reportUnreadableLibrary(path);return nil;}
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,bytes.bytes,bytes.length,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=bytes;libraryAirBytes(library,bytes.bytes,bytes.length);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}
- (id<MTLLibrary>)newLibraryWithURL:(NSURL *)url error:(NSError **)error {
 if(!url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 return [(id<MTLDevice>)self newLibraryWithFile:url.path error:error];
}
- (id<MTLLibrary>)newDefaultLibraryWithBundle:(NSBundle *)bundle error:(NSError **)error {
 NSURL *url=[bundle URLForResource:@"default" withExtension:@"metallib"];
 if(!url){if(error)*error=nbError(@"the bundle has no default.metallib");return nil;}
 return [(id<MTLDevice>)self newLibraryWithURL:url error:error];
}"""

new_block = """static bool fileHasMtlbMagic(NSString *p) {
 if(!p.length)return false;
 int fd=open(p.fileSystemRepresentation,O_RDONLY);
 if(fd<0)return false;
 uint8_t magic[4]={};
 const ssize_t n=read(fd,magic,4);
 close(fd);
 return n==4 && magic[0]=='M' && magic[1]=='T' && magic[2]=='L' && magic[3]=='B';
}
static NSString *resolveCachedMetallibPath(NSString *path) {
 if(!path.length)return nil;
 if(fileHasMtlbMagic(path))return path;
 NSString *rel=path;
 for(NSString *prefix in @[@"/private/preboot/Cryptexes/OS",@"/System/Cryptexes/OS",@"/private/preboot"]) {
  if([rel hasPrefix:prefix]) {rel=[rel substringFromIndex:prefix.length];break;}
 }
 if(![rel hasPrefix:@"/"])rel=[@"/" stringByAppendingString:rel];
 for(NSString *cacheRoot in @[@"/private/var/redwood-hot/metallib-cache",@"/redwood/metallib-cache"]) {
  NSString *cand=[cacheRoot stringByAppendingString:rel];
  if(fileHasMtlbMagic(cand))return cand;
 }
 return [[NSFileManager defaultManager] fileExistsAtPath:path]?path:nil;
}
- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSString *resolved=resolveCachedMetallibPath(path);
 NSString *target=resolved?resolved:path;
 NSData *bytes=target?[NSData dataWithContentsOfFile:target options:NSDataReadingMappedIfSafe error:error]:nil;
 if(!bytes){if(target)reportUnreadableLibrary(target);return nil;}
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,bytes.bytes,bytes.length,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=bytes;libraryAirBytes(library,bytes.bytes,bytes.length);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}
- (id<MTLLibrary>)newLibraryWithURL:(NSURL *)url error:(NSError **)error {
 if(!url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}
 return [(id<MTLDevice>)self newLibraryWithFile:url.path error:error];
}
- (id<MTLLibrary>)newDefaultLibraryWithBundle:(NSBundle *)bundle error:(NSError **)error {
 NSURL *url=[bundle URLForResource:@"default" withExtension:@"metallib"];
 if(url)return [(id<MTLDevice>)self newLibraryWithURL:url error:error];
 NSString *bp=bundle.bundlePath;
 if(bp.length) {
  for(NSString *sub in @[@"default.metallib",@"Resources/default.metallib"]) {
   NSString *cand=resolveCachedMetallibPath([bp stringByAppendingPathComponent:sub]);
   if(cand)return [(id<MTLDevice>)self newLibraryWithFile:cand error:error];
  }
  NBLOG(@"native-metal: missing default.metallib for bundle %@",bp);
 }
 if(error)*error=nbError(@"the bundle has no default.metallib");
 return nil;
}"""

if "resolveCachedMetallibPath" not in s:
    assert s.count(old_block) == 1, f"old_block count={s.count(old_block)}"
    fe.write_text(s.replace(old_block, new_block, 1))
    print("PATCHED NativeBridgeMetalFrontend.mm (metallib-cache fallback)")
else:
    print("NativeBridgeMetalFrontend.mm already has resolveCachedMetallibPath")

env = os.environ.copy()
env["PATH"] = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")

nm = root / "adrenometal"
b = root / "build-plugin"
plugin_mm = b / "RedwoodMetalPlugin.mm"
compat_h = b / "gen/metal_sdk_compat.h"
ios_cxx = str(root / "bin/ios-clang++")
bridge = str(root / "out-bridge/libnative_metal_bridge.a")
out_pl = root / "out-plugin/RedwoodMetal.bundle/RedwoodMetal"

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
subprocess.run(["codesign", "-v", str(out_pl)], env=env, check=True)
d_pl = out_pl.read_bytes()
print(f"PLUGIN_METALLIB_T57_OK size={len(d_pl)} sha256={hashlib.sha256(d_pl).hexdigest()}")
