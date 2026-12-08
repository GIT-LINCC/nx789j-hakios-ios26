#!/usr/bin/env python3
"""v58 Wave 25 RedwoodMetal_gpu32 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu31`, preserving the EXACT frozen 6-file `metal2vulkan`
baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M31-2 (preserved): Dynamic compute-barrier TG cap, O(1) dispatch_variant probe,
      two-tier ArgumentBufferLayout cache, lock-free `familyForCaller()` + `supportsFamily:` cache,
      quiet RO system foreign archive, expected `FailOnBinaryArchiveMiss` fast-path, and
      CoreImage `CIKernelMetalLib.h` / `additionalCompilerArguments` forwarding.
  - M32-1 (NEW, `NativeBridgeMetalFrontend.mm` — Authentic 4-Tier `NBFunction` Reflection for
      `returnType`, `arguments`, `dataTypeDescription`, `typeName`, `members` & `NBLibrary`
      `reflectionForFunctionWithName:`):
      * Root cause proven on live silicon (`v58-wave25` COM6 L5503-5515) + iOS 26.6.2
        `CoreImage.framework` (`dyld_shared_cache_arm64e.09` `0x19e01b780` & `0x19e01d12c`) +
        `Metal.framework` (`dyld_shared_cache_arm64e.01` `_MTLDevice`/`_MTLFunctionInternal`):
        After `G31` fixed `CIKernelMetalLib.h` compilation, `SBRendererService[267]` obtained a
        real `NBFunction` and CoreImage's `0x19e01b780` queried `[fn returnType]` and
        `[fn arguments]`. `NBFunction` lacked both selectors -> `missingSignature()` returned
        `nil` -> CoreImage's argument vector stayed NULL -> SIGSEGV (`far=0`) at `0x19e01d12c`.
      * Implements crash-proof, lock-ordered (`function` -> `library`, zero deadlock),
        re-entrancy-guarded 4-tier reflection on `NBFunction` + full `MTLType`/`MTLArgument` SPI
        (`NBDataType`, `NBTypeNameSPI`, `NBArgumentReflectionSPI`):
          - Tier 1: Apple `_MTLLibrary -reflectionForFunctionWithName:` (`MTLFunctionReflectionInternal`,
            pure in-process `MTLB` reflection parser — works for `MTLFunctionTypeVisible (5)`
            `[[stitchable]]` without `[device compiler]`!).
          - Tier 2: Apple `_MTLFunctionInternal` (`newFunctionWithName:` / `newExternFunctionWithName:`
            -> `returnType` / `arguments`, plus guarded `initializePublicMetadata` for `type == 5`
            when `-[_MTLDevice compiler]` is `nil`).
          - Tier 3: Pure-C++17 MSL/CoreImage source signature parser (`m32ParseMslFunctionSignature`)
            over `NBLibrary.sourceText` saved by `newLibraryWithSource:options:error:`, producing
            exact `MTLDataType` (`Float4`/`Half4`/`Float2`/`Void` etc.) and CoreImage struct
            `typeName`s (`coreimage::sampler`, `coreimage::destination`, etc.) or legacy `-fcikernel`
            4-arg sampler lowering (`Texture`, `Sampler`, `Pointer`, `Float2`).
          - Tier 4: Runtime pipeline reflection fallback (`nmb_render_pipeline_reflection` /
            `nmb_compute_pipeline_reflection`) + safe non-nil `NBDataType(MTLDataTypeNone)` / `@[]`.
  - M32-2 (NEW, `g1-RedwoodMetalPlugin.mm` — Clean NUL-Terminated `g32-v58` Component ID +
      Banner `+G32-v58`, preserving 129-entry `__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu31 or Turnip *_gpu1..gpu23).
"""
from __future__ import annotations

import difflib
import hashlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/root/hakios-nx789j-gpu")
WORK_ROOT = ROOT / "gpu2-opt"
AM_DIR = WORK_ROOT / "AdrenoMetal"
BP_DIR = WORK_ROOT / "build-plugin-g32-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G32_DIR = ROOT / ".g32_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu32"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G32_FE_OUT = OUT_DIR / "g32-v58-frontend.patch"
PATCH_G32_PLUGIN_OUT = OUT_DIR / "g32-v58-plugin.patch"

RO_T117_ROOT = Path("/root/hakios-nx789j/gpu2-t117")
RO_PM4_O = RO_T117_ROOT / "build-plugin/AdrenoPM4.o"
RO_GEN_DIR = RO_T117_ROOT / "build-plugin/gen"
RO_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
RO_MESA_INC = Path("/root/hakios-nx789j/mesa-t135/include")

CLANGXX = "/opt/unixnu-linux/llvm/bin/clang++"
LD64 = "/opt/unixnu-linux/CommandLineTools/usr/bin/ld"
STRIP = "/opt/unixnu-linux/CommandLineTools/usr/bin/strip"
OTOOL = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
NM = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
CODESIGN = "/root/hakios-nx789j/host-bin/codesign"

EXPECTED_GPU17_RID = "f8fcb6abbe64cdd789acdc1de82d16fb"
EXPECTED_G32_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58"


def run(cmd: list[str], cwd: Path | None = None, capture: bool = False, timeout: int = 300) -> str:
    print(f"+ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=capture, text=True, timeout=timeout)
    if res.returncode != 0:
        if capture:
            if res.stdout:
                print(res.stdout, flush=True)
            if res.stderr:
                print(res.stderr, flush=True)
        raise subprocess.CalledProcessError(res.returncode, cmd)
    return res.stdout if capture else ""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    c = text.count(old)
    assert c == 1, f"{label}: expected 1 match, got {c}"
    return text.replace(old, new, 1)


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


def patch_frontend_mm(text: str) -> str:
    # 1. M32-1a: Add reflection cache & sourceText properties to NBLibrary & NBFunction
    text = replace_once(
        text,
        r"""@interface NBLibrary : NBObject
@property(nonatomic) NmbLibrary *handle;
@property(nonatomic,strong) id storage;          // what keeps the metallib's bytes mapped: its functions' bitcode, for stitching
@property(nonatomic) const uint8_t *bytes;
@property(nonatomic) size_t length;
- (id<MTLFunction>)nb_newFunctionWithName:(NSString *)name constantValues:(MTLFunctionConstantValues *)values zeroRest:(BOOL)zeroRest
                                    error:(NSError **)error;
@end
@interface NBArgumentEncoder : NBObject
@property(nonatomic) NmbArgumentEncoder *handle;
@end
@interface NBFunction : NBObject
@property(nonatomic) NmbFunction *handle;
@property(nonatomic,copy) NSString *sourceName;
@property(nonatomic,copy) NSString *name;
@property(nonatomic) MTLFunctionType functionType;
@property(nonatomic) std::string constantsText;   // name:type:hex of each constant value it was specialized with (the journal's)
@property(nonatomic,strong) NBLibrary *library;      // where it came from (stitching reads its bitcode), and the values it was
@property(nonatomic,strong) NSData *bitCodeHashData;
@property(nonatomic,strong) MTLFunctionConstantValues *constantValues;   // specialized with (nil: none), for the zero-rest rebuild of a refused pipeline
@end""",
        r"""@interface NBLibrary : NBObject
@property(nonatomic) NmbLibrary *handle;
@property(nonatomic,strong) id storage;          // what keeps the metallib's bytes mapped: its functions' bitcode, for stitching
@property(nonatomic) const uint8_t *bytes;
@property(nonatomic) size_t length;
@property(nonatomic,copy) NSString *sourceText;  // M32-1: MSL source retained by newLibraryWithSource: for Tier-3 signature reflection
@property(nonatomic,strong) id appleReflectionLibrary;
@property(nonatomic) BOOL appleReflectionLibraryResolved;
- (id<MTLFunction>)nb_newFunctionWithName:(NSString *)name constantValues:(MTLFunctionConstantValues *)values zeroRest:(BOOL)zeroRest
                                    error:(NSError **)error;
@end
@interface NBArgumentEncoder : NBObject
@property(nonatomic) NmbArgumentEncoder *handle;
@end
@interface NBFunction : NBObject
@property(nonatomic) NmbFunction *handle;
@property(nonatomic,copy) NSString *sourceName;
@property(nonatomic,copy) NSString *name;
@property(nonatomic) MTLFunctionType functionType;
@property(nonatomic) std::string constantsText;   // name:type:hex of each constant value it was specialized with (the journal's)
@property(nonatomic,strong) NBLibrary *library;      // where it came from (stitching reads its bitcode), and the values it was
@property(nonatomic,strong) NSData *bitCodeHashData;
@property(nonatomic,strong) id appleReflectionObject;
@property(nonatomic) BOOL appleReflectionObjectResolved;
@property(nonatomic,strong) id appleReflectionFunction;
@property(nonatomic) BOOL appleReflectionFunctionResolved;
@property(nonatomic,strong) MTLType *cachedReturnType;
@property(nonatomic) BOOL returnTypeResolved;
@property(nonatomic,strong) NSArray *cachedArguments;
@property(nonatomic) BOOL argumentsResolved;
@property(nonatomic,strong) MTLFunctionConstantValues *constantValues;   // specialized with (nil: none), for the zero-rest rebuild of a refused pipeline
@end""",
        "M32-1a:library_function_reflection_props",
    )

    # 2. M32-1b: Add typeNameValue to NBStructType & explicitDataTypeDescription to NBArgument
    text = replace_once(
        text,
        r"""@interface NBStructType : MTLStructType
@property(nonatomic,strong) NSArray *memberList;
@end
@implementation NBStructType
- (MTLDataType)dataType {return MTLDataTypeStruct;}
- (NSArray<MTLStructMember *> *)members {return _memberList;}
- (MTLStructMember *)memberByName:(NSString *)name {
 for(NBStructMember *member in _memberList)if([member.name isEqualToString:name])return member;
 return nil;
}
@end""",
        r"""@interface NBStructType : MTLStructType
@property(nonatomic,strong) NSArray *memberList;
@property(nonatomic,copy) NSString *typeNameValue;
@end
@implementation NBStructType
- (MTLDataType)dataType {return MTLDataTypeStruct;}
- (NSString *)typeName {return _typeNameValue;}
- (NSArray<MTLStructMember *> *)members {return _memberList?:@[];}
- (MTLStructMember *)memberByName:(NSString *)name {
 for(NBStructMember *member in _memberList)if([member.name isEqualToString:name])return member;
 return nil;
}
@end""",
        "M32-1b:NBStructType_typeName",
    )

    text = replace_once(
        text,
        r"""@interface NBArgument : MTLArgument
@property(nonatomic,strong) NSDictionary *json;
@property(nonatomic,strong) NBStructType *madeStruct;   // made once: callers walk its members by identity
@end""",
        r"""@interface NBArgument : MTLArgument
@property(nonatomic,strong) NSDictionary *json;
@property(nonatomic,strong) NBStructType *madeStruct;   // made once: callers walk its members by identity
@property(nonatomic,strong) MTLType *explicitDataTypeDescription;
@end""",
        "M32-1c:NBArgument_explicitDesc",
    )

    # 3. M32-1d: Insert NBDataType, SPI categories, pure-C++17 MSL signature parser, and 4-tier NBFunction reflection
    text = replace_once(
        text,
        r"""static id computeReflection(const NmbComputePipelineDescriptor *p) {
 NSDictionary *json=reflectionJSON(nmb_compute_pipeline_reflection(p),"compute pipeline");
 if(!json)return nil;
 NBComputePipelineReflection *reflection=[NBComputePipelineReflection new];reflection.argumentList=reflectionArguments(json[@"bindings"]);
 return reflection;
}

// ---- heaps ----""",
        r"""static id computeReflection(const NmbComputePipelineDescriptor *p) {
 NSDictionary *json=reflectionJSON(nmb_compute_pipeline_reflection(p),"compute pipeline");
 if(!json)return nil;
 NBComputePipelineReflection *reflection=[NBComputePipelineReflection new];reflection.argumentList=reflectionArguments(json[@"bindings"]);
 return reflection;
}

// ---- M32-1: NBFunction reflection (returnType, arguments, MTLType/MTLArgument SPI) ----
// Pure-C++17 MSL/CoreImage signature parser (Tier-3 fallback when Apple's in-process MTLB
// reflection is unavailable, e.g., [[stitchable]] kernels whose _MTLFunctionInternal defers
// to [device compiler] which is nil on _MTLDevice).
static constexpr uint32_t kM32DataTypeNone    = 0;
static constexpr uint32_t kM32DataTypeStruct  = 1;
static constexpr uint32_t kM32DataTypeTexture = 58;
static constexpr uint32_t kM32DataTypeSampler = 59;
static constexpr uint32_t kM32DataTypePointer = 60;
static constexpr uint32_t kM32DataTypeVoid    = 61;
static constexpr uint32_t kM32ArgTypeBuffer   = 0;
static constexpr uint32_t kM32ArgTypeTexture  = 2;
static constexpr uint32_t kM32ArgTypeSampler  = 3;
static constexpr uint32_t kM32ArgTypeValue    = 18; // 0x12: CoreImage/Metal value/struct param

struct M32ParsedParam {
 std::string name;
 uint32_t argType = kM32ArgTypeValue;
 uint32_t dataType = kM32DataTypeNone;
 uint32_t index = 0;
 std::string structTypeName;
};

struct M32ParsedSignature {
 bool found = false;
 uint32_t returnDataType = kM32DataTypeNone;
 std::string returnTypeName;
 std::vector<M32ParsedParam> params;
};

static inline bool m32IsIdentStart(unsigned char c) {
 return (c>='a' && c<='z') || (c>='A' && c<='Z') || c=='_';
}
static inline bool m32IsIdentChar(unsigned char c) {
 return m32IsIdentStart(c) || (c>='0' && c<='9');
}
static inline bool m32IsSpace(unsigned char c) {
 return c==' ' || c=='\t' || c=='\n' || c=='\r' || c=='\f' || c=='\v';
}
static std::string m32Trim(const std::string &s) {
 size_t a=0,b=s.size();
 while(a<b && m32IsSpace((unsigned char)s[a]))++a;
 while(b>a && m32IsSpace((unsigned char)s[b-1]))--b;
 return s.substr(a,b-a);
}
static std::string m32StripCommentsAndPreproc(const char *src,size_t maxBytes) {
 if(!src || !*src)return {};
 const size_t rawLen=strnlen(src,maxBytes);
 std::string out;
 out.reserve(rawLen);
 bool atLineStart=true;
 for(size_t i=0;i<rawLen;) {
  const char c=src[i];
  // Block comment
  if(c=='/' && i+1<rawLen && src[i+1]=='*') {
   out.push_back(' ');i+=2;
   while(i+1<rawLen && !(src[i]=='*' && src[i+1]=='/')) {
    if(src[i]=='\n')out.push_back('\n');
    ++i;
   }
   i=(i+1<rawLen)?i+2:rawLen;
   continue;
  }
  // Line comment
  if(c=='/' && i+1<rawLen && src[i+1]=='/') {
   while(i<rawLen && src[i]!='\n')++i;
   continue;
  }
  // Preprocessor directive at line start (handling backslash line continuations)
  if(atLineStart && c=='#') {
   while(i<rawLen) {
    if(src[i]=='\\' && i+1<rawLen && src[i+1]=='\n'){out.push_back('\n');i+=2;continue;}
    if(src[i]=='\\' && i+2<rawLen && src[i+1]=='\r' && src[i+2]=='\n'){out.push_back('\n');i+=3;continue;}
    if(src[i]=='\n'){out.push_back('\n');++i;break;}
    ++i;
   }
   atLineStart=true;
   continue;
  }
  // String literal: keep "C" for `extern "C"`, neutralize everything else to spaces
  if(c=='"' || c=='\'') {
   const char q=c;
   const bool isExternC=(q=='"' && i+2<rawLen && src[i+1]=='C' && src[i+2]=='"');
   if(isExternC) {
    out.append("\"C\"");i+=3;atLineStart=false;continue;
   }
   out.push_back(' ');++i;
   while(i<rawLen && src[i]!=q) {
    if(src[i]=='\\' && i+1<rawLen)i+=2;
    else {if(src[i]=='\n')out.push_back('\n');++i;}
   }
   if(i<rawLen)++i;
   atLineStart=false;
   continue;
  }
  out.push_back(c);
  if(c=='\n')atLineStart=true;
  else if(!m32IsSpace((unsigned char)c))atLineStart=false;
  ++i;
 }
 return out;
}
static std::string m32StripBrackets(const std::string &in,std::string *extractedAttrs) {
 std::string out;
 out.reserve(in.size());
 for(size_t i=0;i<in.size();) {
  if(i+1<in.size() && in[i]=='[' && in[i+1]=='[') {
   size_t depth=2,j=i+2;
   while(j<in.size() && depth>0) {
    if(in[j]=='[')++depth;
    else if(in[j]==']')--depth;
    ++j;
   }
   if(extractedAttrs) {
    if(!extractedAttrs->empty())extractedAttrs->push_back(' ');
    extractedAttrs->append(in.substr(i,j-i));
   }
   out.push_back(' ');
   i=j;
  } else {
   out.push_back(in[i++]);
  }
 }
 return out;
}
static bool m32ParseAttrIndex(const std::string &attrs,const char *key,uint32_t &outIdx) {
 const size_t klen=strlen(key);
 size_t pos=0;
 while((pos=attrs.find(key,pos))!=std::string::npos) {
  const bool leftOk=(pos==0 || !m32IsIdentChar((unsigned char)attrs[pos-1]));
  size_t p=pos+klen;
  while(p<attrs.size() && m32IsSpace((unsigned char)attrs[p]))++p;
  if(leftOk && p<attrs.size() && attrs[p]=='(') {
   ++p;
   while(p<attrs.size() && m32IsSpace((unsigned char)attrs[p]))++p;
   if(p<attrs.size() && attrs[p]>='0' && attrs[p]<='9') {
    unsigned long v=0;
    while(p<attrs.size() && attrs[p]>='0' && attrs[p]<='9') {
     v=v*10u+(unsigned long)(attrs[p]-'0');
     if(v>1024u)v=1024u;
     ++p;
    }
    outIdx=(uint32_t)v;
    return true;
   }
  }
  pos+=klen;
 }
 return false;
}
static bool m32IsSystemBuiltinAttr(const std::string &attrs) {
 if(attrs.empty())return false;
 static const char *const kBuiltins[]={
  "stage_in","position","vertex_id","instance_id","base_vertex","base_instance",
  "thread_position_in_grid","thread_position_in_threadgroup","threadgroup_position_in_grid",
  "threads_per_grid","threads_per_threadgroup","thread_index_in_threadgroup",
  "thread_index_in_simdgroup","simdgroup_index_in_threadgroup","front_facing",
  "sample_id","sample_mask","point_coord","render_target_array_index","viewport_array_index",
  "color(","depth(","barycentric_coord","primitive_id"
 };
 for(const char *b:kBuiltins)if(attrs.find(b)!=std::string::npos)return true;
 return false;
}
static uint32_t m32ScalarOrVecDataType(const std::string &t) {
 struct Entry { const char *name; uint32_t dt; };
 static const Entry kTable[]={
  {"void",kM32DataTypeVoid},
  {"sample_t",6},{"coreimage::sample_t",6},
  {"sample_h",19},{"coreimage::sample_h",19},
  {"float",3},{"float2",4},{"float3",5},{"float4",6},
  {"packed_float2",4},{"packed_float3",5},{"packed_float4",6},
  {"float2x2",7},{"float2x3",8},{"float2x4",9},
  {"float3x2",10},{"float3x3",11},{"float3x4",12},
  {"float4x2",13},{"float4x3",14},{"float4x4",15},
  {"half",16},{"half2",17},{"half3",18},{"half4",19},
  {"packed_half2",17},{"packed_half3",18},{"packed_half4",19},
  {"half2x2",20},{"half2x3",21},{"half2x4",22},
  {"half3x2",23},{"half3x3",24},{"half3x4",25},
  {"half4x2",26},{"half4x3",27},{"half4x4",28},
  {"int",29},{"int32_t",29},{"int2",30},{"int3",31},{"int4",32},
  {"uint",33},{"uint32_t",33},{"uint2",34},{"uint3",35},{"uint4",36},
  {"short",37},{"int16_t",37},{"short2",38},{"short3",39},{"short4",40},
  {"ushort",41},{"uint16_t",41},{"ushort2",42},{"ushort3",43},{"ushort4",44},
  {"char",45},{"int8_t",45},{"char2",46},{"char3",47},{"char4",48},
  {"uchar",49},{"uint8_t",49},{"uchar2",50},{"uchar3",51},{"uchar4",52},
  {"bool",53},{"bool2",54},{"bool3",55},{"bool4",56},
  {"metal::sampler",kM32DataTypeSampler},
 };
 for(const auto &e:kTable)if(t==e.name)return e.dt;
 return kM32DataTypeNone;
}
static std::string m32CoreImageStructName(const std::string &t,bool ciContext) {
 if(t=="coreimage::sampler" || t=="coreimage::Sampler" || (ciContext && (t=="sampler" || t=="Sampler")))
  return "coreimage::sampler";
 if(t=="coreimage::sampler_h" || t=="coreimage::Sampler_h" || (ciContext && (t=="sampler_h" || t=="Sampler_h")))
  return "coreimage::sampler_h";
 if(t=="coreimage::destination" || t=="coreimage::Destination" || (ciContext && (t=="destination" || t=="Destination")))
  return "coreimage::destination";
 if(t=="coreimage::priv::destination" || t=="coreimage::priv::Destination")
  return "coreimage::priv::destination";
 if(t=="coreimage::priv::destination_h" || t=="coreimage::priv::Destination_h" ||
    t=="coreimage::destination_h" || t=="coreimage::Destination_h" ||
    (ciContext && (t=="destination_h" || t=="Destination_h")))
  return "coreimage::priv::destination_h";
 if(t=="coreimage::group::destination" || t=="coreimage::group::Destination")
  return "coreimage::group::destination";
 if(t=="coreimage::group::destination_h" || t=="coreimage::group::Destination_h")
  return "coreimage::group::destination_h";
 return {};
}
static std::string m32NormalizeTypeTokens(const std::string &raw,bool &isPtrOrRef,bool &isMetalTexture) {
 isPtrOrRef=false;
 isMetalTexture=false;
 std::string noAttr=m32StripBrackets(raw,nullptr);
 // Strip template arguments <...> while noting texture* templates
 std::string collapsed;
 collapsed.reserve(noAttr.size());
 int angleDepth=0;
 for(size_t i=0;i<noAttr.size();++i) {
  const char c=noAttr[i];
  if(c=='<'){++angleDepth;continue;}
  if(c=='>'){if(angleDepth>0)--angleDepth;continue;}
  if(angleDepth>0)continue;
  if(c=='*' || c=='&'){isPtrOrRef=true;collapsed.push_back(' ');continue;}
  collapsed.push_back(c);
 }
 // Tokenize and drop storage/cv qualifiers
 std::vector<std::string> toks;
 for(size_t i=0;i<collapsed.size();) {
  while(i<collapsed.size() && m32IsSpace((unsigned char)collapsed[i]))++i;
  if(i>=collapsed.size())break;
  size_t j=i;
  while(j<collapsed.size() && !m32IsSpace((unsigned char)collapsed[j]))++j;
  std::string tok=collapsed.substr(i,j-i);
  i=j;
  if(tok=="const" || tok=="volatile" || tok=="device" || tok=="constant" ||
     tok=="thread" || tok=="threadgroup" || tok=="inline" || tok=="static" ||
     tok=="extern" || tok=="\"C\"" || tok=="kernel" || tok=="vertex" || tok=="fragment" ||
     tok=="struct" || tok=="class" || tok=="typename" || tok=="constexpr" ||
     tok=="FUNCTION_ATTRIBUTES") continue;
  toks.push_back(tok);
 }
 if(toks.empty())return {};
 // Handle "unsigned int" -> "uint", "unsigned short" -> "ushort", "unsigned char" -> "uchar"
 if(toks.size()>=2 && toks[0]=="unsigned") {
  if(toks[1]=="int")return "uint";
  if(toks[1]=="short")return "ushort";
  if(toks[1]=="char")return "uchar";
 }
 if(toks.size()==1 && toks[0]=="unsigned")return "uint";
 std::string t=toks.back();
 // Strip leading "::"
 if(t.size()>2 && t[0]==':' && t[1]==':')t=t.substr(2);
 // Check metal::texture* / texture* / depth*
 std::string bare=t;
 if(bare.rfind("metal::",0)==0)bare=bare.substr(7);
 if(bare.rfind("texture1d",0)==0 || bare.rfind("texture2d",0)==0 ||
    bare.rfind("texture3d",0)==0 || bare.rfind("texturecube",0)==0 ||
    bare.rfind("depth2d",0)==0 || bare.rfind("depthcube",0)==0) {
  isMetalTexture=true;
  return bare;
 }
 if(t=="metal::sampler")return t;
 if(t.rfind("metal::",0)==0)return bare;
 return t;
}
static M32ParsedSignature m32ParseMslFunctionSignature(const char *source,const char *funcName,uint32_t functionType) {
 M32ParsedSignature result;
 if(!source || !*source || !funcName || !*funcName)return result;
 const std::string wanted(funcName);
 const size_t wlen=wanted.size();
 const std::string clean=m32StripCommentsAndPreproc(source,512u*1024u);
 if(clean.empty())return result;
 const bool ciContext=(strstr(source,"coreimage")!=nullptr || strstr(source,"CIKERNELMETALLIB")!=nullptr ||
                       functionType==4u || functionType==5u);
 struct Candidate {
  std::string retRaw;
  size_t paramStart=0,paramEnd=0;
  bool isDef=false;
 };
 Candidate bestDef,bestDecl;
 bool hasDef=false,hasDecl=false;
 size_t pos=0;
 while((pos=clean.find(wanted,pos))!=std::string::npos) {
  const size_t nameEnd=pos+wlen;
  const bool leftOk=(pos==0 || !m32IsIdentChar((unsigned char)clean[pos-1]));
  const bool rightOk=(nameEnd==clean.size() || !m32IsIdentChar((unsigned char)clean[nameEnd]));
  pos=nameEnd;
  if(!leftOk || !rightOk)continue;
  // Skip member access `.name` / `->name`
  size_t back=pos-wlen;
  while(back>0 && m32IsSpace((unsigned char)clean[back-1]))--back;
  if(back>0 && (clean[back-1]=='.' || (back>=2 && clean[back-2]=='-' && clean[back-1]=='>')))continue;
  // Next non-space must be '('
  size_t lp=nameEnd;
  while(lp<clean.size() && m32IsSpace((unsigned char)clean[lp]))++lp;
  if(lp>=clean.size() || clean[lp]!='(')continue;
  // Match balanced ')'
  int pDepth=1;
  size_t rp=lp+1;
  while(rp<clean.size() && pDepth>0) {
   if(clean[rp]=='(')++pDepth;
   else if(clean[rp]==')')--pDepth;
   ++rp;
  }
  if(pDepth!=0)continue;
  const size_t paramStart=lp+1,paramEnd=rp-1;
  // Check what follows ')': skip whitespace, const, noexcept, [[...]]
  size_t after=rp;
  while(after<clean.size()) {
   while(after<clean.size() && m32IsSpace((unsigned char)clean[after]))++after;
   if(after+1<clean.size() && clean[after]=='[' && clean[after+1]=='[') {
    int bd=2;after+=2;
    while(after<clean.size() && bd>0){if(clean[after]=='[')++bd;else if(clean[after]==']')--bd;++after;}
    continue;
   }
   if(clean.compare(after,5,"const")==0 && (after+5>=clean.size() || !m32IsIdentChar((unsigned char)clean[after+5]))){after+=5;continue;}
   if(clean.compare(after,8,"noexcept")==0 && (after+8>=clean.size() || !m32IsIdentChar((unsigned char)clean[after+8]))){after+=8;continue;}
   break;
  }
  if(after>=clean.size() || (clean[after]!='{' && clean[after]!=';'))continue;
  const bool isDef=(clean[after]=='{');
  // Scan backward from name start to find return type span (stop at ; { } or single :)
  size_t rs=pos-wlen;
  while(rs>0) {
   const char ch=clean[rs-1];
   if(ch==';' || ch=='{' || ch=='}')break;
   if(ch==':' && (rs<2 || clean[rs-2]!=':') && (rs>=clean.size() || clean[rs]!=':'))break;
   --rs;
  }
  std::string retSpan=m32Trim(clean.substr(rs,(pos-wlen)-rs));
  // If name was qualified e.g. `coreimage::myKernel`, strip trailing `coreimage::` from retSpan
  if(retSpan.size()>=2 && retSpan.compare(retSpan.size()-2,2,"::")==0) {
   size_t q=retSpan.size()-2;
   while(q>0 && (m32IsIdentChar((unsigned char)retSpan[q-1]) || retSpan[q-1]==':'))--q;
   retSpan=m32Trim(retSpan.substr(0,q));
  }
  if(retSpan.empty())continue;
  // Must classify as a valid return type (rejects statements like `return foo()`)
  bool rPtr=false,rTex=false;
  const std::string normRet=m32NormalizeTypeTokens(retSpan,rPtr,rTex);
  if(normRet.empty() || normRet=="return" || normRet=="else" || normRet=="case")continue;
  const uint32_t retDt=m32ScalarOrVecDataType(normRet);
  const std::string retCi=m32CoreImageStructName(normRet,ciContext);
  if(retDt==kM32DataTypeNone && retCi.empty() && !rTex && !rPtr)continue;
  Candidate cand{retSpan,paramStart,paramEnd,isDef};
  if(isDef){bestDef=cand;hasDef=true;}
  else {bestDecl=cand;hasDecl=true;}
 }
 if(!hasDef && !hasDecl)return result;
 const Candidate &chosen=hasDef?bestDef:bestDecl;
 {
  bool rPtr=false,rTex=false;
  const std::string normRet=m32NormalizeTypeTokens(chosen.retRaw,rPtr,rTex);
  const std::string retCi=m32CoreImageStructName(normRet,ciContext);
  if(!retCi.empty()){result.returnDataType=kM32DataTypeStruct;result.returnTypeName=retCi;}
  else if(rTex){result.returnDataType=kM32DataTypeTexture;}
  else {result.returnDataType=m32ScalarOrVecDataType(normRet);}
 }
 result.found=true;
 // Split parameter list on top-level commas
 const std::string plist=m32Trim(clean.substr(chosen.paramStart,chosen.paramEnd-chosen.paramStart));
 if(plist.empty() || plist=="void")return result;
 std::vector<std::string> items;
 {
  int ad=0,pd=0,bd=0;
  size_t s=0;
  for(size_t i=0;i<=plist.size();++i) {
   const char c=(i<plist.size())?plist[i]:',';
   if(c=='<')++ad;
   else if(c=='>'){if(ad>0)--ad;}
   else if(c=='(')++pd;
   else if(c==')'){if(pd>0)--pd;}
   else if(c=='[')++bd;
   else if(c==']'){if(bd>0)--bd;}
   else if(c==',' && ad==0 && pd==0 && bd==0) {
    items.push_back(m32Trim(plist.substr(s,i-s)));
    s=i+1;
   }
  }
 }
 uint32_t seqIdx=0;
 for(const std::string &rawItem:items) {
  if(rawItem.empty())continue;
  std::string attrs;
  std::string noAttr=m32StripBrackets(rawItem,&attrs);
  if(m32IsSystemBuiltinAttr(attrs))continue;
  // Strip trailing default argument `= ...`
  {
   int ad=0,pd=0;
   for(size_t i=0;i<noAttr.size();++i) {
    if(noAttr[i]=='<')++ad;
    else if(noAttr[i]=='>'){if(ad>0)--ad;}
    else if(noAttr[i]=='(')++pd;
    else if(noAttr[i]==')'){if(pd>0)--pd;}
    else if(noAttr[i]=='=' && ad==0 && pd==0){noAttr=noAttr.substr(0,i);break;}
   }
  }
  noAttr=m32Trim(noAttr);
  if(noAttr.empty() || noAttr=="void")continue;
  // Separate trailing parameter identifier from type (respecting `type name`, `type *name`, `type &name`, unnamed `type`)
  std::string pName,typePart=noAttr;
  {
   size_t end=noAttr.size();
   // Strip C array suffix `[N]` if any
   while(end>0 && noAttr[end-1]==']') {
    size_t lb=noAttr.rfind('[',end-1);
    if(lb==std::string::npos)break;
    end=lb;
    while(end>0 && m32IsSpace((unsigned char)noAttr[end-1]))--end;
   }
   size_t idEnd=end,idStart=end;
   while(idStart>0 && m32IsIdentChar((unsigned char)noAttr[idStart-1]))--idStart;
   const std::string candName=noAttr.substr(idStart,idEnd-idStart);
   std::string before=m32Trim(noAttr.substr(0,idStart));
   if(!before.empty() && !candName.empty() && m32IsIdentStart((unsigned char)candName[0]) &&
      candName!="const" && candName!="int" && candName!="short" && candName!="char") {
    pName=candName;
    typePart=before;
   } else {
    pName="arg"+std::to_string(seqIdx);
    typePart=noAttr.substr(0,end);
   }
  }
  bool isPtrOrRef=false,isTex=false;
  const std::string normType=m32NormalizeTypeTokens(typePart,isPtrOrRef,isTex);
  if(normType.empty())continue;
  uint32_t explicitIdx=seqIdx;
  const bool hasBufAttr=m32ParseAttrIndex(attrs,"buffer",explicitIdx);
  const bool hasTexAttr=!hasBufAttr && m32ParseAttrIndex(attrs,"texture",explicitIdx);
  const bool hasSmpAttr=!hasBufAttr && !hasTexAttr && m32ParseAttrIndex(attrs,"sampler",explicitIdx);
  const std::string ciStruct=m32CoreImageStructName(normType,ciContext);
  if(!ciStruct.empty()) {
   if(functionType!=5u && (ciStruct=="coreimage::sampler" || ciStruct=="coreimage::sampler_h")) {
    // Legacy -fcikernel (functionType != 5) lowers coreimage::sampler into 4 args:
    // texture2d (58), metal::sampler (59), constant float4x4& (60), float2 (4).
    result.params.push_back({pName+"_t",kM32ArgTypeValue,kM32DataTypeTexture,seqIdx++,{}});
    result.params.push_back({pName+"_s",kM32ArgTypeValue,kM32DataTypeSampler,seqIdx++,{}});
    result.params.push_back({pName+"_m",kM32ArgTypeValue,kM32DataTypePointer,seqIdx++,{}});
    result.params.push_back({pName+"_dc",kM32ArgTypeValue,4u,seqIdx++,{}});
   } else {
    result.params.push_back({pName,kM32ArgTypeValue,kM32DataTypeStruct,seqIdx++,ciStruct});
   }
   continue;
  }
  if(hasTexAttr || isTex) {
   result.params.push_back({pName,kM32ArgTypeTexture,kM32DataTypeTexture,hasTexAttr?explicitIdx:seqIdx,{}});
   ++seqIdx;
   continue;
  }
  if(hasSmpAttr) {
   result.params.push_back({pName,kM32ArgTypeSampler,kM32DataTypeSampler,explicitIdx,{}});
   ++seqIdx;
   continue;
  }
  if(hasBufAttr) {
   result.params.push_back({pName,kM32ArgTypeBuffer,kM32DataTypePointer,explicitIdx,{}});
   ++seqIdx;
   continue;
  }
  const uint32_t dt=m32ScalarOrVecDataType(normType);
  if(dt!=kM32DataTypeNone) {
   const uint32_t effDt=(isPtrOrRef && dt!=kM32DataTypeSampler && (functionType==4u || functionType==5u))?kM32DataTypePointer:dt;
   result.params.push_back({pName,kM32ArgTypeValue,effDt,seqIdx++,{}});
  } else if(isPtrOrRef) {
   result.params.push_back({pName,(functionType==4u || functionType==5u)?kM32ArgTypeValue:kM32ArgTypeBuffer,kM32DataTypePointer,seqIdx++,{}});
  } else {
   result.params.push_back({pName,kM32ArgTypeValue,kM32DataTypeStruct,seqIdx++,normType});
  }
 }
 return result;
}

@interface NBDataType : MTLType
@property(nonatomic) MTLDataType dataTypeValue;
@property(nonatomic,copy) NSString *typeNameValue;
@end
@implementation NBDataType
- (MTLDataType)dataType {return _dataTypeValue;}
- (NSString *)typeName {return _typeNameValue;}
@end
@implementation NBTextureReferenceType (NBTypeNameSPI)
- (NSString *)typeName {return self.json[@"typeName"];}
@end
@implementation NBPointerType (NBTypeNameSPI)
- (NSString *)typeName {return self.json[@"typeName"];}
@end
@implementation NBArrayType (NBTypeNameSPI)
- (NSString *)typeName {return self.json[@"typeName"];}
@end
@implementation NBStructMember (NBTypeNameSPI)
- (NSString *)typeName {return self.json[@"typeName"];}
@end
@implementation NBArgument (NBArgumentReflectionSPI)
- (MTLType *)dataTypeDescription {
 if(self.explicitDataTypeDescription)return self.explicitDataTypeDescription;
 if(MTLStructType *st=self.bufferStructType)return st;
 if(MTLPointerType *pt=self.bufferPointerType)return pt;
 NBDataType *dt=[NBDataType new];
 dt.dataTypeValue=(self.type==MTLArgumentTypeBuffer)?self.bufferDataType:
                  (self.type==MTLArgumentTypeTexture)?MTLDataTypeTexture:
                  (self.type==MTLArgumentTypeSampler)?MTLDataTypeSampler:MTLDataTypeNone;
 dt.typeNameValue=self.json[@"typeName"];
 return dt;
}
- (NSString *)typeName {
 if(self.explicitDataTypeDescription && [self.explicitDataTypeDescription respondsToSelector:sel_registerName("typeName")])
  return ((NSString *(*)(id,SEL))objc_msgSend)(self.explicitDataTypeDescription,sel_registerName("typeName"));
 return self.json[@"typeName"];
}
- (NSArray<MTLStructMember *> *)members {
 MTLType *desc=self.dataTypeDescription;
 if([desc isKindOfClass:[MTLStructType class]])return [(MTLStructType *)desc members];
 return self.bufferStructType.members;
}
@end

static id appleReflectionLibraryFor(NBLibrary *library) {
 if(!library || !gDeviceObject)return nil;
 static thread_local bool inLibReflection=false;
 if(inLibReflection)return nil;
 @synchronized(library) {
  if(library.appleReflectionLibraryResolved)return library.appleReflectionLibrary;
  library.appleReflectionLibraryResolved=YES;
  const uint8_t *bytes=library.bytes;
  const size_t length=library.length;
  if(!bytes || length<88 || memcmp(bytes,"MTLB",4))return nil;
  inLibReflection=true;
  @try {
   Class base=objc_getClass("_MTLDevice");
   SEL newLibSel=@selector(newLibraryWithData:error:);
   Method m=base?class_getInstanceMethod(base,newLibSel):nullptr;
   if(m) {
    dispatch_data_t ddata=dispatch_data_create(bytes,length,nullptr,DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    NSError *err=nil;
    typedef void *(*NBNewLibraryDataIMP)(id,SEL,dispatch_data_t,NSError **);
    void *rawLib=((NBNewLibraryDataIMP)method_getImplementation(m))(gDeviceObject,newLibSel,ddata,&err);
    library.appleReflectionLibrary=rawLib?(__bridge_transfer id)rawLib:nil;
   }
  } @catch(NSException *e) {
   (void)e;
   library.appleReflectionLibrary=nil;
  }
  inLibReflection=false;
  return library.appleReflectionLibrary;
 }
}
// Tier 1: _MTLLibrary -reflectionForFunctionWithName: (+0 autoreleased MTLFunctionReflectionInternal;
// works in-process for MTLFunctionTypeVisible == 5 without [device compiler]).
static id appleFunctionReflectionFor(NBFunction *function) {
 @synchronized(function) {
  if(function.appleReflectionObjectResolved)return function.appleReflectionObject;
  function.appleReflectionObjectResolved=YES;
  NBLibrary *library=function.library;
  NSString *lookupName=function.sourceName?:function.name;
  if(!library || !lookupName.length)return nil;
  id appleLib=appleReflectionLibraryFor(library);
  if(!appleLib)return nil;
  const SEL reflSel=sel_registerName("reflectionForFunctionWithName:");
  if(![appleLib respondsToSelector:reflSel])return nil;
  __block id refl=nil;
  onLargeStack(^{
   @try {
    refl=((id (*)(id,SEL,NSString *))objc_msgSend)(appleLib,reflSel,lookupName);
   } @catch(NSException *e) {
    (void)e;
    refl=nil;
   }
  });
  function.appleReflectionObject=refl;
  return refl;
 }
}
// Tier 2: _MTLLibrary newFunctionWithName: / newExternFunctionWithName: (+1 retained _MTLFunctionInternal).
static id appleReflectionFunctionFor(NBFunction *function) {
 @synchronized(function) {
  if(function.appleReflectionFunctionResolved)return function.appleReflectionFunction;
  function.appleReflectionFunctionResolved=YES;
  NBLibrary *library=function.library;
  NSString *lookupName=function.sourceName?:function.name;
  if(!library || !lookupName.length)return nil;
  id appleLib=appleReflectionLibraryFor(library);
  if(!appleLib)return nil;
  id appleFn=nil;
  @try {
   if([appleLib respondsToSelector:@selector(newFunctionWithName:)]) {
    typedef void *(*NBNewFunctionIMP)(id,SEL,NSString *);
    void *rawFn=((NBNewFunctionIMP)objc_msgSend)(appleLib,@selector(newFunctionWithName:),lookupName);
    appleFn=rawFn?(__bridge_transfer id)rawFn:nil;
   }
   if(!appleFn && [appleLib respondsToSelector:sel_registerName("newExternFunctionWithName:")]) {
    typedef void *(*NBNewExternIMP)(id,SEL,NSString *);
    void *rawFn=((NBNewExternIMP)objc_msgSend)(appleLib,sel_registerName("newExternFunctionWithName:"),lookupName);
    appleFn=rawFn?(__bridge_transfer id)rawFn:nil;
   }
  } @catch(NSException *e) {
   (void)e;
   appleFn=nil;
  }
  function.appleReflectionFunction=appleFn;
  return appleFn;
 }
}
static MTLType *nbMakeReturnTypeFromParsed(const M32ParsedSignature &sig) {
 if(!sig.found)return nil;
 if(sig.returnDataType==kM32DataTypeStruct && !sig.returnTypeName.empty()) {
  NBStructType *st=[NBStructType new];
  st.memberList=@[];
  st.typeNameValue=[NSString stringWithUTF8String:sig.returnTypeName.c_str()];
  return st;
 }
 NBDataType *dt=[NBDataType new];
 dt.dataTypeValue=(MTLDataType)sig.returnDataType;
 if(!sig.returnTypeName.empty())dt.typeNameValue=[NSString stringWithUTF8String:sig.returnTypeName.c_str()];
 return dt;
}
static NSArray *nbMakeArgumentsFromParsed(const M32ParsedSignature &sig) {
 if(!sig.found)return nil;
 NSMutableArray *arr=[NSMutableArray arrayWithCapacity:sig.params.size()];
 for(const M32ParsedParam &p:sig.params) {
  NBArgument *arg=[NBArgument new];
  NSString *pName=[NSString stringWithUTF8String:p.name.c_str()]?:@"";
  NSMutableDictionary *j=[NSMutableDictionary dictionaryWithDictionary:@{
   @"name":pName,
   @"type":@(p.argType),
   @"access":@(MTLArgumentAccessReadOnly),
   @"index":@(p.index),
   @"used":@YES,
   @"argument":@YES,
  }];
  if(!p.structTypeName.empty()) {
   NSString *tn=[NSString stringWithUTF8String:p.structTypeName.c_str()];
   if(tn)j[@"typeName"]=tn;
   NBStructType *st=[NBStructType new];
   st.memberList=@[];
   st.typeNameValue=tn;
   arg.explicitDataTypeDescription=st;
  } else {
   NBDataType *dt=[NBDataType new];
   dt.dataTypeValue=(MTLDataType)p.dataType;
   arg.explicitDataTypeDescription=dt;
  }
  arg.json=j;
  [arr addObject:arg];
 }
 return arr;
}
@implementation NBLibrary (NBFunctionReflection)
- (id)reflectionForFunctionWithName:(NSString *)name {
 if(!name.length)return nil;
 id appleLib=appleReflectionLibraryFor(self);
 const SEL reflSel=sel_registerName("reflectionForFunctionWithName:");
 if(!appleLib || ![appleLib respondsToSelector:reflSel])return nil;
 __block id refl=nil;
 onLargeStack(^{
  @try {
   refl=((id (*)(id,SEL,NSString *))objc_msgSend)(appleLib,reflSel,name);
  } @catch(NSException *e) {
   (void)e;
   refl=nil;
  }
 });
 return refl;
}
@end
@implementation NBFunction (NBFunctionReflection)
- (MTLType *)returnType {
 @synchronized(self) {
  if(self.returnTypeResolved)return self.cachedReturnType;
  self.returnTypeResolved=YES;
  // Tier 1: Apple _MTLLibrary reflectionForFunctionWithName: (works for Visible/Stitchable == 5)
  if(id refl=appleFunctionReflectionFor(self)) {
   if([refl respondsToSelector:sel_registerName("returnType")]) {
    __block MTLType *rt=nil;
    onLargeStack(^{
     @try {rt=((MTLType *(*)(id,SEL))objc_msgSend)(refl,sel_registerName("returnType"));}
     @catch(NSException *e) {(void)e;}
    });
    if(rt){self.cachedReturnType=rt;return rt;}
   }
  }
  // Tier 2: Apple _MTLFunctionInternal (public metadata in MTLB)
  if(id afn=appleReflectionFunctionFor(self)) {
   if([afn respondsToSelector:sel_registerName("returnType")]) {
    __block MTLType *rt=nil;
    onLargeStack(^{
     @try {
      rt=((MTLType *(*)(id,SEL))objc_msgSend)(afn,sel_registerName("returnType"));
      if(!rt && self.functionType==MTLFunctionTypeVisible &&
         [afn respondsToSelector:sel_registerName("initializePublicMetadata")]) {
       ((void (*)(id,SEL))objc_msgSend)(afn,sel_registerName("initializePublicMetadata"));
       rt=((MTLType *(*)(id,SEL))objc_msgSend)(afn,sel_registerName("returnType"));
      }
     } @catch(NSException *e) {(void)e;}
    });
    if(rt){self.cachedReturnType=rt;return rt;}
   }
  }
  // Tier 3: Pure-C++17 MSL source signature parser (newLibraryWithSource: CoreImage kernels)
  if(self.library.sourceText.length) {
   NSString *lookupName=self.sourceName?:self.name;
   if(lookupName.length) {
    const M32ParsedSignature sig=m32ParseMslFunctionSignature(
        self.library.sourceText.UTF8String,lookupName.UTF8String,(uint32_t)self.functionType);
    if(MTLType *parsed=nbMakeReturnTypeFromParsed(sig)) {
     self.cachedReturnType=parsed;
     return parsed;
    }
   }
  }
  // Tier 4: Safe non-nil fallback (MTLDataTypeNone)
  NBDataType *fallback=[NBDataType new];
  fallback.dataTypeValue=MTLDataTypeNone;
  self.cachedReturnType=fallback;
  return self.cachedReturnType;
 }
}
- (NSArray *)arguments {
 @synchronized(self) {
  if(self.argumentsResolved)return self.cachedArguments;
  self.argumentsResolved=YES;
  // Tier 1: Apple _MTLLibrary reflectionForFunctionWithName: (works for Visible/Stitchable == 5)
  if(id refl=appleFunctionReflectionFor(self)) {
   if([refl respondsToSelector:@selector(arguments)]) {
    __block NSArray *args=nil;
    onLargeStack(^{
     @try {args=((NSArray *(*)(id,SEL))objc_msgSend)(refl,@selector(arguments));}
     @catch(NSException *e) {(void)e;}
    });
    if(args && args.count>0){self.cachedArguments=args;return args;}
   }
  }
  // Tier 2: Apple _MTLFunctionInternal (public metadata in MTLB)
  if(id afn=appleReflectionFunctionFor(self)) {
   if([afn respondsToSelector:@selector(arguments)]) {
    __block NSArray *args=nil;
    onLargeStack(^{
     @try {
      args=((NSArray *(*)(id,SEL))objc_msgSend)(afn,@selector(arguments));
      if((!args || args.count==0) && self.functionType==MTLFunctionTypeVisible &&
         [afn respondsToSelector:sel_registerName("initializePublicMetadata")]) {
       ((void (*)(id,SEL))objc_msgSend)(afn,sel_registerName("initializePublicMetadata"));
       args=((NSArray *(*)(id,SEL))objc_msgSend)(afn,@selector(arguments));
      }
     } @catch(NSException *e) {(void)e;}
    });
    if(args && args.count>0){self.cachedArguments=args;return args;}
   }
  }
  // Tier 3: Pure-C++17 MSL source signature parser (newLibraryWithSource: CoreImage kernels)
  if(self.library.sourceText.length) {
   NSString *lookupName=self.sourceName?:self.name;
   if(lookupName.length) {
    const M32ParsedSignature sig=m32ParseMslFunctionSignature(
        self.library.sourceText.UTF8String,lookupName.UTF8String,(uint32_t)self.functionType);
    if(NSArray *parsed=nbMakeArgumentsFromParsed(sig)) {
     self.cachedArguments=parsed;
     return parsed;
    }
   }
  }
  // Tier 4: Runtime pipeline reflection fallback (standard Vertex/Fragment/Compute functions)
  if(self.handle) {
   NSDictionary *json=nil;
   NSArray *bindings=nil;
   if(self.functionType==MTLFunctionTypeVertex || self.functionType==MTLFunctionTypeFragment) {
    NmbRenderPipelineDescriptor rp={};
    if(self.functionType==MTLFunctionTypeVertex)rp.vertex=self.handle;
    else rp.fragment=self.handle;
    json=reflectionJSON(nmb_render_pipeline_reflection(&rp),"function");
    bindings=json[self.functionType==MTLFunctionTypeVertex?@"vertex":@"fragment"];
   } else if(self.functionType==MTLFunctionTypeKernel) {
    NmbComputePipelineDescriptor cp={};
    cp.function=self.handle;
    json=reflectionJSON(nmb_compute_pipeline_reflection(&cp),"function");
    bindings=json[@"bindings"];
   }
   if(bindings){self.cachedArguments=reflectionArguments(bindings);return self.cachedArguments;}
  }
  self.cachedArguments=@[];
  return self.cachedArguments;
 }
}
@end

// ---- heaps ----""",
        "M32-1d:NBFunction_reflection_4tier",
    )

    # 4. M32-1e: Retain MSL source on NBLibrary in newLibraryWithSource:options:error:
    text = replace_once(
        text,
        r""" dispatch_data_t data=dispatch_data_create(metallib.bytes,metallib.length,nullptr,^{(void)metallib;});
 id<MTLLibrary> library=[(id<MTLDevice>)self newLibraryWithData:data error:error];""",
        r""" dispatch_data_t data=dispatch_data_create(metallib.bytes,metallib.length,nullptr,^{(void)metallib;});
 id<MTLLibrary> library=[(id<MTLDevice>)self newLibraryWithData:data error:error];
 if([library isKindOfClass:[NBLibrary class]])((NBLibrary *)library).sourceText=source;""",
        "M32-1e:retain_source_text_on_NBLibrary",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    # 1. M32-2a: Explicit NUL-terminated __TEXT,__cstring component ID (never adjacent to Rust &str)
    text = replace_once(
        text,
        "static std::string gCacheDirectory;",
        """static std::string gCacheDirectory;
// M32-2: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never
// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.
__attribute__((used)) static const char kRedwoodMetalComponentId[] =
    "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g32-v58";
__attribute__((used)) static const char *volatile kRedwoodMetalComponentIdRef = kRedwoodMetalComponentId;""",
        "M32-2a:nul_terminated_component_id",
    )
    # 2. M32-2b: Update wave banner to +G32-v58
    text = replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58 + m2v",
        "M32-2b:plugin_banner",
    )
    return text


def main() -> int:
    assert BRIDGE_A_G28.is_file(), f"Missing verified gpu28 Rust staticlib: {BRIDGE_A_G28}"
    assert PRE_G27_DIR.is_dir(), f"Missing pre-g27 snapshot dir: {PRE_G27_DIR}"

    preserved: dict[str, str] = {}
    for p in sorted(OUT_DIR.glob("RedwoodMetal_gpu*")):
        if p.name != OUT_BIN.name:
            preserved[p.name] = sha256_file(p)
    for p in sorted(OUT_DIR.glob("libvulkan_freedreno_gpu*.dylib")):
        preserved[p.name] = sha256_file(p)

    # Snapshot clean pre-g32 (g31) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G32_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G32_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m31SanitizeAdditionalCompilerArgs" in fe_old, "Expected g31 M31 baseline in pre-g32 snapshot"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G32_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G32_FE_OUT} ({PATCH_G32_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G32_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G32_PLUGIN_OUT} ({PATCH_G32_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g32.primelist"
    shutil.copy2(PRIMELIST_G22, primelist_path)
    n_prime = len([ln for ln in primelist_path.read_text(encoding="utf-8").splitlines() if ln.strip()])
    assert n_prime == 129, f"Expected 129-entry tiered primelist, got {n_prime}"

    plugin_mm = WORK_ROOT / "g1-RedwoodMetalPlugin.mm"
    sdk_compat = WORK_ROOT / "metal_sdk_compat.h"
    common_flags = [
        CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK),
        "-std=c++17", "-O2", "-fobjc-arc", "-fstack-protector-strong",
        "-include", str(sdk_compat),
        "-I", str(WORK_ROOT), "-I", str(AM_DIR), "-I", str(AM_DIR / "bridge"), "-I", str(AM_DIR / "ShaderCache"),
        "-I", str(RO_GEN_DIR), "-I", str(RO_MESA_INC),
        "-x", "objective-c++",
    ]
    fe_o = BP_DIR / "NativeBridgeMetalFrontend.o"
    pl_o = BP_DIR / "RedwoodMetalPlugin.o"
    run(common_flags + ["-c", str(fe_dst), "-o", str(fe_o)], timeout=180)
    run(common_flags + ["-c", str(plugin_mm), "-o", str(pl_o)], timeout=180)

    bundle_bin = BP_DIR / "RedwoodMetal"
    run(
        [
            CLANGXX, "-target", "arm64e-apple-ios26.0", "-isysroot", str(RO_SDK), f"--ld-path={LD64}",
            "-bundle", "-fstack-protector-strong",
            str(RO_PM4_O), str(fe_o), str(pl_o), str(BRIDGE_A_G28),
            "-Wl,-sectcreate,__DATA,__primelist," + str(primelist_path),
            "-Wl,-exported_symbol,_OBJC_CLASS_$_NativeAdrenoMetalDevice",
            "-Wl,-exported_symbol,_OBJC_METACLASS_$_NativeAdrenoMetalDevice",
            "-lobjc", "-lc++", "-lz",
            "-framework", "Foundation", "-framework", "Metal", "-framework", "IOSurface",
            "-framework", "IOKit", "-framework", "CoreFoundation",
            "-o", str(bundle_bin),
        ],
        timeout=180,
    )
    run([STRIP, "-x", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-s", "-", "-f", "--identifier", "com.apple.RedwoodMetal", str(bundle_bin)], timeout=60)
    run([CODESIGN, "-v", str(bundle_bin)], timeout=60)
    shutil.copy2(bundle_bin, OUT_BIN)
    run([CODESIGN, "-v", str(OUT_BIN)], timeout=60)

    ft = run(["file", str(OUT_BIN)], capture=True, timeout=30).strip()
    print(f"  file: {ft}")
    assert "arm64e" in ft
    deps = run([OTOOL, "-L", str(OUT_BIN)], capture=True, timeout=30)
    for line in deps.splitlines()[1:]:
        dep = line.strip().split(" ")[0]
        if dep:
            assert dep.startswith(("/usr/lib/", "/System/Library/")), f"Non-system dep: {dep}"
    sect = run([OTOOL, "-l", str(OUT_BIN)], capture=True, timeout=30)
    assert "__primelist" in sect
    nm_out = run([NM, "-gU", str(OUT_BIN)], capture=True, timeout=30)
    assert "OBJC_CLASS_$_NativeAdrenoMetalDevice" in nm_out

    raw = OUT_BIN.read_bytes()
    for m in (
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58",
        b"additionalCompilerArguments",
        b"reflectionForFunctionWithName:",
        b"initializePublicMetadata",
        b"coreimage::sampler",
        b"coreimage::destination",
        b"dataTypeDescription",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G32_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu32"
        print(f"  marker OK: {m.rstrip(b'\\x00').decode('ascii')}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu32 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU32_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
