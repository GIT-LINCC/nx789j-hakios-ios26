#!/usr/bin/env python3
"""Patch adrenometal NativeBridgeMetalFrontend.mm to select the best unspecialized MTLB slice from 0xfeedfacf AppleGPU Mach-O containers."""
import subprocess
from pathlib import Path

MM_PATH = Path("/root/hakios-nx789j/gpu2-work/adrenometal/NativeBridgeMetalFrontend.mm")
REPO = MM_PATH.parent

NEW_DATA_METHOD = """- (id<MTLLibrary>)newLibraryWithData:(dispatch_data_t)data error:(NSError **)error {
 const void *bytes=nullptr;size_t size=0;dispatch_data_t mapped=dispatch_data_create_map(data,&bytes,&size);
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=bytes;size_t sliceLen=size;
 if(extractEmbeddedMtlbSlice(bytes,size,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(bytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,sliceBytes,sliceLen,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=mapped;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}"""

OLD_DATA_METHOD = """- (id<MTLLibrary>)newLibraryWithData:(dispatch_data_t)data error:(NSError **)error {
 const void *bytes=nullptr;size_t size=0;dispatch_data_t mapped=dispatch_data_create_map(data,&bytes,&size);
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,bytes,size,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=mapped;libraryAirBytes(library,bytes,size);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}"""

SLICER_HELPERS = """static uint16_t readLE16(const uint8_t *p) {
 return uint16_t(p[0])|(uint16_t(p[1])<<8);
}
static uint32_t readLE32(const uint8_t *p) {
 return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24);
}
static uint32_t readBE32(const uint8_t *p) {
 return (uint32_t(p[0])<<24)|(uint32_t(p[1])<<16)|(uint32_t(p[2])<<8)|uint32_t(p[3]);
}
static uint64_t readLE64(const uint8_t *p) {
 uint64_t v=0;
 for(int i=0;i<8;++i)v|=(uint64_t(p[i])<<(i*8));
 return v;
}
static bool hasMtlbHeader(const uint8_t *p,size_t len) {
 return len>=88 && p[0]=='M' && p[1]=='T' && p[2]=='L' && p[3]=='B';
}
static bool mtlbSliceAllEntriesHaveName(const uint8_t *s,size_t totalSize,uint32_t *outFnCount) {
 if(!hasMtlbHeader(s,totalSize) || s[10]>2)return false;
 const uint64_t fnOff64=readLE64(s+24);
 const uint64_t fnSize64=readLE64(s+32);
 if(fnOff64<88 || fnOff64>totalSize-4 || fnSize64>totalSize-fnOff64-4)return false;
 const size_t fnOff=size_t(fnOff64);
 const size_t entriesEnd=fnOff+4+size_t(fnSize64);
 const uint32_t count=readLE32(s+fnOff);
 if(count==0 || count>size_t(fnSize64)/8)return false;
 size_t at=fnOff+4;
 for(uint32_t i=0;i<count;++i) {
  if(at+8>entriesEnd)return false;
  const uint32_t entrySize=readLE32(s+at);
  if(entrySize<8 || entrySize>entriesEnd-at)return false;
  const size_t entryEnd=at+size_t(entrySize);
  size_t pos=at+4;
  bool sawName=false,sawEndt=false;
  while(pos+4<=entryEnd) {
   const uint8_t *tag=s+pos;
   if(tag[0]=='E'&&tag[1]=='N'&&tag[2]=='D'&&tag[3]=='T') {
    if(pos+4!=entryEnd)return false;
    sawEndt=true;
    break;
   }
   if(pos+6>entryEnd)return false;
   const uint16_t tagLen=readLE16(tag+4);
   if(tagLen>entryEnd-(pos+6))return false;
   if(tag[0]=='N'&&tag[1]=='A'&&tag[2]=='M'&&tag[3]=='E')sawName=true;
   pos+=6+size_t(tagLen);
  }
  if(!sawEndt || !sawName)return false;
  at=entryEnd;
 }
 if(at!=entriesEnd)return false;
 if(outFnCount)*outFnCount=count;
 return true;
}
static bool extractEmbeddedMtlbSlice(const void *rawBuf,size_t len,size_t *outOff,size_t *outSize) {
 if(!rawBuf||!outOff||!outSize||len<4)return false;
 const uint8_t *buf=static_cast<const uint8_t *>(rawBuf);
 if(hasMtlbHeader(buf,len)){*outOff=0;*outSize=len;return true;}
 if(len>=28 && buf[0]==0xca && buf[1]==0xfe && buf[2]==0xba && buf[3]==0xbe) {
  const uint32_t nfat=readBE32(buf+4);
  if(nfat<=(len-8)/20) {
   size_t fallbackOff=0,fallbackSize=0;
   for(uint32_t i=0;i<nfat;++i) {
    const uint8_t *e=buf+8+size_t(i)*20;
    const uint32_t cputype=readBE32(e),offset=readBE32(e+8),size=readBE32(e+12);
    if(offset<=len && size<=len-offset) {
     if(hasMtlbHeader(buf+offset,size)) {
      if(cputype==0x01000017u){*outOff=offset;*outSize=size;return true;}
      if(!fallbackSize){fallbackOff=offset;fallbackSize=size;}
     } else if(size>=92 && buf[offset]==0xcf && buf[offset+1]==0xfa && buf[offset+2]==0xed && buf[offset+3]==0xfe) {
      size_t subOff=0,subSize=0;
      if(!fallbackSize && extractEmbeddedMtlbSlice(buf+offset,size,&subOff,&subSize)) {
       fallbackOff=offset+subOff;fallbackSize=subSize;
      }
     }
    }
   }
   if(fallbackSize){*outOff=fallbackOff;*outSize=fallbackSize;return true;}
  }
 }
 if(len>=92 && buf[0]==0xcf && buf[1]==0xfa && buf[2]==0xed && buf[3]==0xfe) {
  size_t bestOff=0,bestSize=0;
  uint32_t bestCount=0;
  size_t off=0;
  while(off+92<=len) {
   const void *hit=memchr(buf+off,'M',len-off-87);
   if(!hit)break;
   off=size_t(static_cast<const uint8_t *>(hit)-buf);
   if(buf[off+1]=='T'&&buf[off+2]=='L'&&buf[off+3]=='B'&&buf[off+4]==0x01) {
    const uint64_t totalSize64=readLE64(buf+off+16);
    if(totalSize64>=88 && totalSize64<=len-off) {
     const size_t totalSize=size_t(totalSize64);
     uint32_t fnCount=0;
     if(mtlbSliceAllEntriesHaveName(buf+off,totalSize,&fnCount)) {
      if(fnCount>bestCount || (fnCount==bestCount && totalSize>bestSize)) {
       bestCount=fnCount;bestSize=totalSize;bestOff=off;
      }
     }
     off+=totalSize;
     continue;
    }
   }
   off+=1;
  }
  if(bestSize>0){*outOff=bestOff;*outSize=bestSize;return true;}
 }
 return false;
}
"""

OLD_HAS_MAGIC = """static bool fileHasMtlbMagic(NSString *p) {
 if(!p.length)return false;
 int fd=open(p.fileSystemRepresentation,O_RDONLY);
 if(fd<0)return false;
 uint8_t magic[4]={};
 const ssize_t n=read(fd,magic,4);
 close(fd);
 return n==4 && magic[0]=='M' && magic[1]=='T' && magic[2]=='L' && magic[3]=='B';
}"""

NEW_HAS_MAGIC = """static bool fileHasMtlbMagic(NSString *p) {
 if(!p.length)return false;
 int fd=open(p.fileSystemRepresentation,O_RDONLY);
 if(fd<0)return false;
 uint8_t magic[4]={};
 const ssize_t n=read(fd,magic,4);
 close(fd);
 if(n!=4)return false;
 if(magic[0]=='M'&&magic[1]=='T'&&magic[2]=='L'&&magic[3]=='B')return true;
 if((magic[0]==0xca&&magic[1]==0xfe&&magic[2]==0xba&&magic[3]==0xbe)||
    (magic[0]==0xcf&&magic[1]==0xfa&&magic[2]==0xed&&magic[3]==0xfe)) {
  NSData *mapped=[NSData dataWithContentsOfFile:p options:NSDataReadingMappedIfSafe error:nil];
  size_t sliceOff=0,sliceSize=0;
  return mapped && extractEmbeddedMtlbSlice(mapped.bytes,mapped.length,&sliceOff,&sliceSize);
 }
 return false;
}"""

OLD_FILE_METHOD = """- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSString *resolved=resolveCachedMetallibPath(path);
 NSString *target=resolved?resolved:path;
 NSData *bytes=target?[NSData dataWithContentsOfFile:target options:NSDataReadingMappedIfSafe error:error]:nil;
 if(!bytes){if(target)reportUnreadableLibrary(target);return nil;}
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,bytes.bytes,bytes.length,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=bytes;libraryAirBytes(library,bytes.bytes,bytes.length);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}"""

NEW_FILE_METHOD = """- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {
 NSString *resolved=resolveCachedMetallibPath(path);
 NSString *target=resolved?resolved:path;
 NSData *bytes=target?[NSData dataWithContentsOfFile:target options:NSDataReadingMappedIfSafe error:error]:nil;
 if(!bytes){if(target)reportUnreadableLibrary(target);return nil;}
 size_t sliceOff=0,sliceSize=0;
 const void *sliceBytes=bytes.bytes;size_t sliceLen=bytes.length;
 if(extractEmbeddedMtlbSlice(bytes.bytes,bytes.length,&sliceOff,&sliceSize)) {
  sliceBytes=static_cast<const uint8_t *>(bytes.bytes)+sliceOff;sliceLen=sliceSize;
 }
 const uint64_t libraryBegan=nowUs();
 NmbLibrary *handle=nmb_library_new(gDevice,sliceBytes,sliceLen,false);gTimeLibrary.add(libraryBegan);
 if(!handle)return failWith<id<MTLLibrary>>(error,@"library",nil);
 NBLibrary *library=[NBLibrary new];library.handle=handle;library.storage=bytes;libraryAirBytes(library,sliceBytes,sliceLen);
 if(error)*error=nil;return (id<MTLLibrary>)library;
}"""


def main():
    subprocess.run(["git", "-C", str(REPO), "checkout", "-B", "nx789j-crashfix-t58", "baseline/trial-57"], check=True)
    text = MM_PATH.read_text()
    assert text.count(OLD_DATA_METHOD) == 1, "OLD_DATA_METHOD mismatch"
    assert text.count(OLD_HAS_MAGIC) == 1, "OLD_HAS_MAGIC mismatch"
    assert text.count(OLD_FILE_METHOD) == 1, "OLD_FILE_METHOD mismatch"

    text = text.replace(OLD_DATA_METHOD, SLICER_HELPERS + NEW_DATA_METHOD, 1)
    text = text.replace(OLD_HAS_MAGIC, NEW_HAS_MAGIC, 1)
    text = text.replace(OLD_FILE_METHOD, NEW_FILE_METHOD, 1)
    MM_PATH.write_text(text)
    print("PATCHED NativeBridgeMetalFrontend.mm with multi-block unspecialized MTLB selector")

    subprocess.run(["git", "-C", str(REPO), "config", "user.name", "hakios"], check=True)
    subprocess.run(["git", "-C", str(REPO), "config", "user.email", "hakios@local"], check=True)
    subprocess.run(["git", "-C", str(REPO), "add", "NativeBridgeMetalFrontend.mm"], check=True)
    subprocess.run([
        "git", "-C", str(REPO), "commit", "-m",
        "fix(metal): select unspecialized MTLB slice from 0xfeedfacf AppleGPU Mach-O containers",
    ], check=True)
    print(subprocess.run(["git", "-C", str(REPO), "log", "--oneline", "-n", "3"], capture_output=True, text=True, check=True).stdout)
    print("ADRENOMETAL_PATCH_OK")


if __name__ == "__main__":
    main()
