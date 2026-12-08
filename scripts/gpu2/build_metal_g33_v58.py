#!/usr/bin/env python3
"""v58 Wave 26 RedwoodMetal_gpu33 builder (NX789J / SM8750 / Adreno 830 / iOS 26.6.2).

Builds cleanly on top of `RedwoodMetal_gpu32`, preserving the EXACT frozen 6-file `metal2vulkan`
baseline (`NMB_RUNTIME_ID = f8fcb6abbe64cdd789acdc1de82d16fb` -> ZERO cold `gpu-prime`, ZERO new
boot-args!) and reusing the verified Rust staticlib `libnative_metal_bridge_gpu28.a`:

  - M27-1..M32-2 (preserved): Dynamic compute-barrier TG cap, O(1) dispatch_variant probe,
      two-tier ArgumentBufferLayout cache, lock-free `familyForCaller()` + `supportsFamily:` cache,
      quiet RO system foreign archive, expected `FailOnBinaryArchiveMiss` fast-path, CoreImage
      `CIKernelMetalLib.h` / `additionalCompilerArguments` forwarding, and 4-tier `NBFunction`
      reflection (`returnType`, `arguments`, `dataTypeDescription`, `typeName`, `members`).
  - M33-1 (NEW, `NativeBridgeMetalFrontend.mm` — Complete CoreImage/CIKL/`cikl2metal` MSL Signature
      Reflection + Bounded `typedef`/`using` Alias Resolution + Tier-4 Fail-Closed Guard):
      * Root cause proven on live silicon (`v58-wave26b` COM6 L5171-5173) + iOS 26.6.2
        `PhotoImaging.framework` (`0x1ca3f8574`/`0x1ca4a2a68`, CFString `0x1f400aed0`: 7 legacy
        CIKL color kernels `ipt_from_srgb(__sample im)`..`ipt_hue_chroma_filter_luma(__sample ihc, vec3 hcr)`)
        + `CoreImage.framework` (`__TEXT,__cikl2metal_pre`, `__TEXT,__runtimeheader`, `0x19e028220`,
        `0x19e01b780`, `0x19e01d09c`/`0x19e01d12c`):
        `+[CIKernel kernelsWithString:]` transpiles CIKL via `__cikl2metal_pre` into
        `[[stitchable]] vec4 ipt_from_srgb(__sample im)` and compiles with Metal 4.0. `g32`'s
        Tier-3 `m32ScalarOrVecDataType` lacked CoreImage/CIKL type aliases (`vec2/3/4`, `hvec*`,
        `ivec*`, `uvec*`, `bvec*`, `mat2/3/4`, `hmat*`, `__sample`, `__color`, `hsampler`, `ci::*`,
        `sampler2D`, `hsampler2D`), causing Tier 3 to reject all 859 CoreImage/PhotoImaging CIKL
        kernels (`found=false`). Tier 4 then returned `returnType=MTLDataTypeNone(0)` (accepted
        as valid `void` by `0x19e01b8dc`) with `arguments=@[]` -> `0x19e01b780` returned `true`
        with empty `B->vec_32=NULL` -> `0x19e01d09c` crashed at `0x19e01d12c` (`str w11,[x10],#4`,
        `far=0`, `lr=0x19e01d0f4`, `x1=x2=x3=0`).
      * Implements:
          1. Full CoreImage/CIKL/`__cikl2metal_pre`/`CIKernelMetalLibPrivate.h`/`ci::` type table
             (`vec2..4`, `hvec2..4`, `ivec2..4`, `uvec2..4`, `bvec2..4`, `mat2..4`, `hmat2..4`,
             `__sample`, `__color`, `hsampler`, `sampler2D`, `hsampler2D`, `ci::*`, `coreimage::*`),
             plus `_CI_HALF_COLOR_` propagation from `compileArguments` onto `NBLibrary`.
          2. Bounded (<=256 entries, <=8 hops, cycle-safe) file-local `typedef` / `using` alias
             resolver for framework/user custom aliases without letting dead `#if _CI_HALF_COLOR_`
             branches overwrite protected built-in types.
          3. Attribute & qualifier hardening (`__attribute__((...))`, `alignas(...)`, `CI_ALWAYS_INLINE`,
             `__table`, `in`/`out`/`inout`/`uniform`/`lowp`/`mediump`/`highp`/`precision`/`visible`/
             `stitchable`), 2 MiB source scan cap, and namespace-qualified `wanted` tail fallback.
          4. Fail-closed Tier-4 guard for unresolved `Visible (5)` / `Extern (4)` functions: emits
             bounded diagnostic `NBLOG` (<=8/proc) and returns `MTLDataTypeStruct (1)` instead of
             `MTLDataTypeNone (0)`, making `0x19e01b780` return `false` cleanly so `0x19e01f528`
             falls back to CIKL AST struct A rather than ever crashing `0x19e01d12c` with NULL.
  - M33-2 (NEW, `g1-RedwoodMetalPlugin.mm` — Clean NUL-Terminated `g33-v58` Component ID +
      Banner `+G33-v58`, preserving 129-entry `__primelist`).

Strictly isolated to /root/hakios-nx789j-gpu/ (NEVER modifies *_gpu1..gpu32 or Turnip *_gpu1..gpu23).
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
BP_DIR = WORK_ROOT / "build-plugin-g33-v58"
PRE_G27_DIR = ROOT / ".g27_metal_pre"
PRE_G33_DIR = ROOT / ".g33_metal_pre"
OUT_BRIDGE = WORK_ROOT / "out-bridge"
OUT_DIR = ROOT / "out"
OUT_BIN = OUT_DIR / "RedwoodMetal_gpu33"
BRIDGE_A_G28 = OUT_BRIDGE / "libnative_metal_bridge_gpu28.a"
PRIMELIST_G22 = WORK_ROOT / "build-plugin-g22-v58/nx789j_ios26_g22.primelist"

PATCH_G33_FE_OUT = OUT_DIR / "g33-v58-frontend.patch"
PATCH_G33_PLUGIN_OUT = OUT_DIR / "g33-v58-plugin.patch"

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
EXPECTED_G33_COMP = "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g33-v58"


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


def replace_span(text: str, start_marker: str, end_marker: str, replacement: str, label: str) -> str:
    assert text.count(start_marker) == 1, f"{label}: start marker count != 1"
    s = text.index(start_marker)
    e = text.find(end_marker, s)
    assert e > s, f"{label}: end marker not found after start"
    return text[:s] + replacement + text[e:]


def write_if_changed(dst: Path, text: str) -> None:
    if dst.exists() and dst.read_text(encoding="utf-8") == text:
        return
    dst.write_text(text, encoding="utf-8", newline="\n")


M33_PARSER_BLOCK = r"""static constexpr uint32_t kM32DataTypeNone    = 0;
static constexpr uint32_t kM32DataTypeStruct  = 1;
static constexpr uint32_t kM32DataTypeTexture = 58;
static constexpr uint32_t kM32DataTypeSampler = 59;
static constexpr uint32_t kM32DataTypePointer = 60;
static constexpr uint32_t kM32DataTypeVoid    = 61;
static constexpr uint32_t kM32ArgTypeBuffer   = 0;
static constexpr uint32_t kM32ArgTypeTexture  = 2;
static constexpr uint32_t kM32ArgTypeSampler  = 3;
static constexpr uint32_t kM32ArgTypeValue    = 18; // 0x12: CoreImage/Metal value/struct param
static constexpr size_t   kM33MaxSourceBytes  = 2u * 1024u * 1024u;
static constexpr size_t   kM33MaxAliasCount   = 256u;
static constexpr unsigned kM33MaxAliasHops    = 8u;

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
static bool m33HasCiHalfColorFlag(const char *args) {
 if(!args || !*args)return false;
 static constexpr const char kKey[]="-D_CI_HALF_COLOR_";
 static constexpr size_t kLen=sizeof(kKey)-1u;
 const char *p=args;
 while((p=strstr(p,kKey))!=nullptr) {
  const bool leftOk=(p==args || m32IsSpace((unsigned char)p[-1]) || p[-1]=='"' || p[-1]=='\'');
  const char *after=p+kLen;
  p=after;
  if(!leftOk)continue;
  if(*after=='\0' || m32IsSpace((unsigned char)*after) || *after=='"' || *after=='\'')return true;
  if(*after=='=') {
   ++after;
   if(*after=='0' && (after[1]=='\0' || m32IsSpace((unsigned char)after[1]) || after[1]=='"' || after[1]=='\''))return false;
   return *after!='\0';
  }
 }
 return false;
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
static size_t m33SkipParenKeyword(const std::string &in,size_t pos,const char *kw) {
 const size_t klen=strlen(kw);
 if(pos+klen>in.size() || in.compare(pos,klen,kw)!=0)return pos;
 if(pos>0 && m32IsIdentChar((unsigned char)in[pos-1]))return pos;
 size_t j=pos+klen;
 if(j<in.size() && m32IsIdentChar((unsigned char)in[j]))return pos;
 while(j<in.size() && m32IsSpace((unsigned char)in[j]))++j;
 if(j>=in.size() || in[j]!='(')return pos;
 int depth=1;++j;
 while(j<in.size() && depth>0) {
  if(in[j]=='(')++depth;
  else if(in[j]==')')--depth;
  ++j;
 }
 return (depth==0)?j:pos;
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
   continue;
  }
  const size_t afterAttr=m33SkipParenKeyword(in,i,"__attribute__");
  if(afterAttr>i){out.push_back(' ');i=afterAttr;continue;}
  const size_t afterAlign=m33SkipParenKeyword(in,i,"alignas");
  if(afterAlign>i){out.push_back(' ');i=afterAlign;continue;}
  out.push_back(in[i++]);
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
static std::string m33CanonicalCiPrefix(const std::string &raw) {
 std::string t=raw;
 if(t.size()>2 && t[0]==':' && t[1]==':')t=t.substr(2);
 if(t.rfind("ci::",0)==0)return "coreimage::"+t.substr(4);
 return t;
}
static std::string m33StripKnownNamespace(const std::string &raw) {
 std::string t=raw;
 if(t.size()>2 && t[0]==':' && t[1]==':')t=t.substr(2);
 if(t=="metal::sampler")return t;
 if(t.rfind("metal::",0)==0)return t.substr(7);
 if(t.rfind("coreimage::",0)==0)return t.substr(11);
 if(t.rfind("ci::",0)==0)return t.substr(4);
 return t;
}
static uint32_t m33ScalarOrVecDataType(const std::string &raw,bool ciHalfColor) {
 if(raw=="metal::sampler")return kM32DataTypeSampler;
 const std::string t=m33StripKnownNamespace(raw);
 if(t=="vec2")return ciHalfColor?17u:4u;
 if(t=="vec3")return ciHalfColor?18u:5u;
 if(t=="vec4")return ciHalfColor?19u:6u;
 if(t=="__sample" || t=="__color")return ciHalfColor?19u:6u;
 struct Entry { const char *name; uint32_t dt; };
 static const Entry kTable[]={
  {"void",kM32DataTypeVoid},
  {"sample_t",6},{"sample_h",19},
  {"float",3},{"float2",4},{"float3",5},{"float4",6},
  {"packed_float2",4},{"packed_float3",5},{"packed_float4",6},
  {"float2x2",7},{"float2x3",8},{"float2x4",9},
  {"float3x2",10},{"float3x3",11},{"float3x4",12},
  {"float4x2",13},{"float4x3",14},{"float4x4",15},
  {"mat2",7},{"mat3",11},{"mat4",15},
  {"half",16},{"half2",17},{"half3",18},{"half4",19},
  {"hvec2",17},{"hvec3",18},{"hvec4",19},
  {"packed_half2",17},{"packed_half3",18},{"packed_half4",19},
  {"half2x2",20},{"half2x3",21},{"half2x4",22},
  {"half3x2",23},{"half3x3",24},{"half3x4",25},
  {"half4x2",26},{"half4x3",27},{"half4x4",28},
  {"hmat2",20},{"hmat3",24},{"hmat4",28},
  {"int",29},{"int32_t",29},{"int2",30},{"int3",31},{"int4",32},
  {"ivec2",30},{"ivec3",31},{"ivec4",32},
  {"uint",33},{"uint32_t",33},{"uint2",34},{"uint3",35},{"uint4",36},
  {"uvec2",34},{"uvec3",35},{"uvec4",36},
  {"short",37},{"int16_t",37},{"short2",38},{"short3",39},{"short4",40},
  {"ushort",41},{"uint16_t",41},{"ushort2",42},{"ushort3",43},{"ushort4",44},
  {"char",45},{"int8_t",45},{"char2",46},{"char3",47},{"char4",48},
  {"uchar",49},{"uint8_t",49},{"uchar2",50},{"uchar3",51},{"uchar4",52},
  {"bool",53},{"bool2",54},{"bool3",55},{"bool4",56},
  {"bvec2",54},{"bvec3",55},{"bvec4",56},
 };
 for(const auto &e:kTable)if(t==e.name)return e.dt;
 return kM32DataTypeNone;
}
static uint32_t m32ScalarOrVecDataType(const std::string &t) {
 return m33ScalarOrVecDataType(t,false);
}
static std::string m33CoreImageStructName(const std::string &raw,bool ciContext,bool ciHalfColor) {
 const std::string t=m33CanonicalCiPrefix(raw);
 if(t=="hsampler" || t=="coreimage::hsampler")return "coreimage::sampler_h";
 if(t=="coreimage::sampler" || t=="coreimage::Sampler" || (ciContext && (t=="sampler" || t=="Sampler")))
  return ciHalfColor?"coreimage::sampler_h":"coreimage::sampler";
 if(t=="coreimage::sampler_h" || t=="coreimage::Sampler_h" || (ciContext && (t=="sampler_h" || t=="Sampler_h")))
  return "coreimage::sampler_h";
 if(t=="coreimage::destination" || t=="coreimage::Destination" || (ciContext && (t=="destination" || t=="Destination")))
  return ciHalfColor?"coreimage::priv::destination_h":"coreimage::destination";
 if(t=="coreimage::priv::destination" || t=="coreimage::priv::Destination")
  return ciHalfColor?"coreimage::priv::destination_h":"coreimage::priv::destination";
 if(t=="coreimage::priv::destination_h" || t=="coreimage::priv::Destination_h" ||
    t=="coreimage::destination_h" || t=="coreimage::Destination_h" ||
    (ciContext && (t=="destination_h" || t=="Destination_h")))
  return "coreimage::priv::destination_h";
 if(t=="coreimage::group::destination" || t=="coreimage::group::Destination")
  return ciHalfColor?"coreimage::group::destination_h":"coreimage::group::destination";
 if(t=="coreimage::group::destination_h" || t=="coreimage::group::Destination_h")
  return "coreimage::group::destination_h";
 return {};
}
static std::string m32CoreImageStructName(const std::string &t,bool ciContext) {
 return m33CoreImageStructName(t,ciContext,false);
}
static bool m33IsMetalTextureName(const std::string &raw) {
 const std::string bare=m33StripKnownNamespace(raw);
 return bare.rfind("texture1d",0)==0 || bare.rfind("texture2d",0)==0 ||
        bare.rfind("texture3d",0)==0 || bare.rfind("texturecube",0)==0 ||
        bare.rfind("depth2d",0)==0 || bare.rfind("depthcube",0)==0 ||
        bare=="sampler2D" || bare=="hsampler2D";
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
 // Tokenize and drop storage/cv/CIKL qualifiers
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
     tok=="FUNCTION_ATTRIBUTES" || tok=="CI_ALWAYS_INLINE" ||
     tok=="visible" || tok=="stitchable" || tok=="in" || tok=="out" || tok=="inout" ||
     tok=="uniform" || tok=="lowp" || tok=="mediump" || tok=="highp" || tok=="precision" ||
     tok=="restrict" || tok=="__restrict" || tok=="__restrict__" || tok=="__table") continue;
  toks.push_back(tok);
 }
 if(toks.empty())return {};
 // Handle "unsigned int" -> "uint", "unsigned short" -> "ushort", "unsigned char" -> "uchar"
 if(toks.size()>=2 && toks[0]=="unsigned") {
  if(toks[1]=="int")return "uint";
  if(toks[1]=="short")return "ushort";
  if(toks[1]=="char")return "uchar";
 }
 if(toks.size()>=2 && toks[0]=="signed") {
  if(toks[1]=="int")return "int";
  if(toks[1]=="short")return "short";
  if(toks[1]=="char")return "char";
 }
 if(toks.size()==1 && toks[0]=="unsigned")return "uint";
 if(toks.size()==1 && toks[0]=="signed")return "int";
 std::string t=toks.back();
 if(t.size()>2 && t[0]==':' && t[1]==':')t=t.substr(2);
 if(m33IsMetalTextureName(t)) {
  isMetalTexture=true;
  return m33StripKnownNamespace(t);
 }
 if(t=="metal::sampler")return t;
 if(t.rfind("metal::",0)==0)return t.substr(7);
 return t;
}
struct M33TypeAlias {
 std::string alias;
 std::string target;
};
static bool m33IsProtectedBuiltinType(const std::string &name) {
 if(m33ScalarOrVecDataType(name,false)!=kM32DataTypeNone)return true;
 if(!m33CoreImageStructName(name,true,false).empty())return true;
 if(m33IsMetalTextureName(name))return true;
 return false;
}
static bool m33IsSimpleIdent(const std::string &s) {
 if(s.empty() || !m32IsIdentStart((unsigned char)s[0]))return false;
 for(size_t i=1;i<s.size();++i)if(!m32IsIdentChar((unsigned char)s[i]))return false;
 return true;
}
static void m33RecordAlias(std::vector<M33TypeAlias> &aliases,const std::string &alias,const std::string &target) {
 if(!m33IsSimpleIdent(alias) || target.empty() || alias==target)return;
 if(m33IsProtectedBuiltinType(alias))return;
 for(auto &e:aliases) {
  if(e.alias==alias){e.target=target;return;}
 }
 if(aliases.size()<kM33MaxAliasCount)aliases.push_back({alias,target});
}
static std::vector<M33TypeAlias> m33CollectTypeAliases(const std::string &clean) {
 std::vector<M33TypeAlias> aliases;
 size_t start=0;
 for(size_t i=0;i<=clean.size();++i) {
  const char c=(i<clean.size())?clean[i]:';';
  if(c!=';' && c!='{' && c!='}')continue;
  if(c==';' && i>start) {
   const std::string stmt=m32Trim(clean.substr(start,i-start));
   if(stmt.size()>8 && stmt.size()<256 &&
      stmt.find('(')==std::string::npos && stmt.find(')')==std::string::npos &&
      stmt.find(',')==std::string::npos) {
    if(stmt.compare(0,7,"typedef")==0 && m32IsSpace((unsigned char)stmt[7]) &&
       stmt.find('=')==std::string::npos) {
     std::string body=m32Trim(stmt.substr(7));
     size_t end=body.size();
     while(end>0 && m32IsIdentChar((unsigned char)body[end-1]))--end;
     const std::string alias=body.substr(end);
     const std::string targetRaw=m32Trim(body.substr(0,end));
     bool p=false,tx=false;
     const std::string target=m32NormalizeTypeTokens(targetRaw,p,tx);
     if(!p && !target.empty())m33RecordAlias(aliases,alias,target);
    } else if(stmt.compare(0,5,"using")==0 && m32IsSpace((unsigned char)stmt[5])) {
     const size_t eq=stmt.find('=');
     if(eq!=std::string::npos) {
      const std::string alias=m32Trim(stmt.substr(5,eq-5));
      const std::string targetRaw=m32Trim(stmt.substr(eq+1));
      bool p=false,tx=false;
      const std::string target=m32NormalizeTypeTokens(targetRaw,p,tx);
      if(!p && !target.empty())m33RecordAlias(aliases,alias,target);
     }
    }
   }
  }
  start=i+1;
 }
 return aliases;
}
static std::string m33ResolveAlias(const std::string &name,const std::vector<M33TypeAlias> &aliases,bool &isMetalTexture) {
 if(aliases.empty() || name.empty())return name;
 std::string cur=name;
 for(unsigned hop=0;hop<kM33MaxAliasHops;++hop) {
  if(m33IsMetalTextureName(cur)){isMetalTexture=true;return m33StripKnownNamespace(cur);}
  if(m33ScalarOrVecDataType(cur,false)!=kM32DataTypeNone || !m33CoreImageStructName(cur,true,false).empty())return cur;
  const std::string bare=m33StripKnownNamespace(cur);
  const std::string *next=nullptr;
  for(const auto &a:aliases) {
   if(a.alias==cur || a.alias==bare){next=&a.target;break;}
  }
  if(!next || *next==cur)break;
  cur=*next;
 }
 if(m33IsMetalTextureName(cur)){isMetalTexture=true;return m33StripKnownNamespace(cur);}
 return cur;
}
static M32ParsedSignature m33ParseMslFunctionSignatureCore(
    const std::string &clean,const std::vector<M33TypeAlias> &aliases,
    const std::string &wanted,uint32_t functionType,bool ciContext,bool ciHalfColor) {
 M32ParsedSignature result;
 const size_t wlen=wanted.size();
 if(clean.empty() || wlen==0)return result;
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
  // Check what follows ')': skip whitespace, const, noexcept, [[...]], __attribute__((...))
  size_t after=rp;
  while(after<clean.size()) {
   while(after<clean.size() && m32IsSpace((unsigned char)clean[after]))++after;
   if(after+1<clean.size() && clean[after]=='[' && clean[after+1]=='[') {
    int bd=2;after+=2;
    while(after<clean.size() && bd>0){if(clean[after]=='[')++bd;else if(clean[after]==']')--bd;++after;}
    continue;
   }
   const size_t nextAttr=m33SkipParenKeyword(clean,after,"__attribute__");
   if(nextAttr>after){after=nextAttr;continue;}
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
  std::string normRet=m32NormalizeTypeTokens(retSpan,rPtr,rTex);
  if(normRet.empty() || normRet=="return" || normRet=="else" || normRet=="case")continue;
  normRet=m33ResolveAlias(normRet,aliases,rTex);
  const uint32_t retDt=m33ScalarOrVecDataType(normRet,ciHalfColor);
  const std::string retCi=m33CoreImageStructName(normRet,ciContext,ciHalfColor);
  if(retDt==kM32DataTypeNone && retCi.empty() && !rTex && !rPtr)continue;
  Candidate cand{retSpan,paramStart,paramEnd,isDef};
  if(isDef){bestDef=cand;hasDef=true;}
  else {bestDecl=cand;hasDecl=true;}
 }
 if(!hasDef && !hasDecl)return result;
 const Candidate &chosen=hasDef?bestDef:bestDecl;
 {
  bool rPtr=false,rTex=false;
  std::string normRet=m32NormalizeTypeTokens(chosen.retRaw,rPtr,rTex);
  normRet=m33ResolveAlias(normRet,aliases,rTex);
  const std::string retCi=m33CoreImageStructName(normRet,ciContext,ciHalfColor);
  if(!retCi.empty()){result.returnDataType=kM32DataTypeStruct;result.returnTypeName=retCi;}
  else if(rTex){result.returnDataType=kM32DataTypeTexture;}
  else {result.returnDataType=m33ScalarOrVecDataType(normRet,ciHalfColor);}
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
  std::string normType=m32NormalizeTypeTokens(typePart,isPtrOrRef,isTex);
  if(normType.empty())continue;
  normType=m33ResolveAlias(normType,aliases,isTex);
  uint32_t explicitIdx=seqIdx;
  const bool hasBufAttr=m32ParseAttrIndex(attrs,"buffer",explicitIdx);
  const bool hasTexAttr=!hasBufAttr && m32ParseAttrIndex(attrs,"texture",explicitIdx);
  const bool hasSmpAttr=!hasBufAttr && !hasTexAttr && m32ParseAttrIndex(attrs,"sampler",explicitIdx);
  const std::string ciStruct=m33CoreImageStructName(normType,ciContext,ciHalfColor);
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
  const uint32_t dt=m33ScalarOrVecDataType(normType,ciHalfColor);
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
static M32ParsedSignature m33ParseMslFunctionSignature(
    const char *source,const char *funcName,uint32_t functionType,bool ciHalfColor) {
 M32ParsedSignature empty;
 if(!source || !*source || !funcName || !*funcName)return empty;
 const std::string clean=m32StripCommentsAndPreproc(source,kM33MaxSourceBytes);
 if(clean.empty())return empty;
 const bool ciContext=(strstr(source,"coreimage")!=nullptr || strstr(source,"CIKERNELMETALLIB")!=nullptr ||
                       strstr(source,"__ci_client_namespace__")!=nullptr || strstr(source,"__sample")!=nullptr ||
                       functionType==4u || functionType==5u);
 const std::vector<M33TypeAlias> aliases=m33CollectTypeAliases(clean);
 const std::string wanted(funcName);
 M32ParsedSignature sig=m33ParseMslFunctionSignatureCore(clean,aliases,wanted,functionType,ciContext,ciHalfColor);
 if(!sig.found) {
  const size_t sep=wanted.rfind("::");
  if(sep!=std::string::npos && sep+2<wanted.size()) {
   sig=m33ParseMslFunctionSignatureCore(clean,aliases,wanted.substr(sep+2),functionType,ciContext,ciHalfColor);
  }
 }
 return sig;
}
static M32ParsedSignature m32ParseMslFunctionSignature(const char *source,const char *funcName,uint32_t functionType) {
 return m33ParseMslFunctionSignature(source,funcName,functionType,false);
}

"""


def patch_frontend_mm(text: str) -> str:
    # 1. M33-1a: Track _CI_HALF_COLOR_ flag on NBLibrary alongside sourceText
    text = replace_once(
        text,
        "@property(nonatomic,copy) NSString *sourceText;  // M32-1: MSL source retained by newLibraryWithSource: for Tier-3 signature reflection\n",
        "@property(nonatomic,copy) NSString *sourceText;  // M32-1: MSL source retained by newLibraryWithSource: for Tier-3 signature reflection\n"
        "@property(nonatomic) BOOL sourceCiHalfColor;     // M33-1: _CI_HALF_COLOR_ active in compile options\n",
        "M33-1a:library_ci_half_color_prop",
    )

    # 2. M33-1b: Replace pure-C++17 MSL signature parser with M33 CoreImage/CIKL/typedef-aware version
    text = replace_span(
        text,
        "static constexpr uint32_t kM32DataTypeNone    = 0;\n",
        "@interface NBDataType : MTLType\n",
        M33_PARSER_BLOCK,
        "M33-1b:upgraded_cikl_msl_parser",
    )

    # 3. M33-1c: Pass sourceCiHalfColor into Tier-3 returnType + fail-closed Tier-4 guard for Visible/Extern
    text = replace_once(
        text,
        r"""  // Tier 3: Pure-C++17 MSL source signature parser (newLibraryWithSource: CoreImage kernels)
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
  return self.cachedReturnType;""",
        r"""  // Tier 3: Pure-C++17 MSL/CIKL source signature parser (newLibraryWithSource: CoreImage kernels)
  if(self.library.sourceText.length) {
   NSString *lookupName=self.sourceName?:self.name;
   if(lookupName.length) {
    const M32ParsedSignature sig=m33ParseMslFunctionSignature(
        self.library.sourceText.UTF8String,lookupName.UTF8String,
        (uint32_t)self.functionType,(bool)self.library.sourceCiHalfColor);
    if(MTLType *parsed=nbMakeReturnTypeFromParsed(sig)) {
     self.cachedReturnType=parsed;
     return parsed;
    }
   }
  }
  // Tier 4: Fail-closed fallback for unresolved Visible/Extern functions (prevents CoreImage
  // 0x19e01b780 from accepting MTLDataTypeNone(0) with empty arguments and crashing 0x19e01d12c).
  NBDataType *fallback=[NBDataType new];
  if(self.functionType==MTLFunctionTypeVisible || self.functionType==(MTLFunctionType)4) {
   static std::atomic<int> gM33UnresolvedLog{0};
   if(gM33UnresolvedLog.fetch_add(1)<8) {
    NBLOG(@"native-metal: unresolved reflection fn=%@ ftype=%lu hasSrc=%d srcLen=%lu appleLib=%d",
          self.sourceName?:self.name,(unsigned long)self.functionType,
          self.library.sourceText.length>0?1:0,(unsigned long)self.library.sourceText.length,
          self.library.appleReflectionLibrary?1:0);
   }
   fallback.dataTypeValue=MTLDataTypeStruct;
  } else {
   fallback.dataTypeValue=MTLDataTypeNone;
  }
  self.cachedReturnType=fallback;
  return self.cachedReturnType;""",
        "M33-1c:returnType_ciHalfColor_and_fail_closed",
    )

    # 4. M33-1d: Pass sourceCiHalfColor into Tier-3 arguments
    text = replace_once(
        text,
        r"""  // Tier 3: Pure-C++17 MSL source signature parser (newLibraryWithSource: CoreImage kernels)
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
  }""",
        r"""  // Tier 3: Pure-C++17 MSL/CIKL source signature parser (newLibraryWithSource: CoreImage kernels)
  if(self.library.sourceText.length) {
   NSString *lookupName=self.sourceName?:self.name;
   if(lookupName.length) {
    const M32ParsedSignature sig=m33ParseMslFunctionSignature(
        self.library.sourceText.UTF8String,lookupName.UTF8String,
        (uint32_t)self.functionType,(bool)self.library.sourceCiHalfColor);
    if(NSArray *parsed=nbMakeArgumentsFromParsed(sig)) {
     self.cachedArguments=parsed;
     return parsed;
    }
   }
  }""",
        "M33-1d:arguments_ciHalfColor",
    )

    # 5. M33-1e: Capture _CI_HALF_COLOR_ flag from compileArguments on NBLibrary
    text = replace_once(
        text,
        r""" NSString *warnings=nil,*failure=nil;
 NSData *metallib=compileMetalSource(source,compileArguments(options,source),&warnings,&failure);
 if(!metallib) {
  NBLOG(@"native-metal: newLibraryWithSource: %@ | compiler %s",[failure substringToIndex:MIN(failure.length,(NSUInteger)300)],gCompilerLoaded);
  if(error)*error=[NSError errorWithDomain:MTLLibraryErrorDomain code:MTLLibraryErrorCompileFailure userInfo:@{NSLocalizedDescriptionKey:failure}];
  return nil;
 }
 dispatch_data_t data=dispatch_data_create(metallib.bytes,metallib.length,nullptr,^{(void)metallib;});
 id<MTLLibrary> library=[(id<MTLDevice>)self newLibraryWithData:data error:error];
 if([library isKindOfClass:[NBLibrary class]])((NBLibrary *)library).sourceText=source;""",
        r""" NSString *warnings=nil,*failure=nil;
 NSString *compArgs=compileArguments(options,source);
 NSData *metallib=compileMetalSource(source,compArgs,&warnings,&failure);
 if(!metallib) {
  NBLOG(@"native-metal: newLibraryWithSource: %@ | compiler %s",[failure substringToIndex:MIN(failure.length,(NSUInteger)300)],gCompilerLoaded);
  if(error)*error=[NSError errorWithDomain:MTLLibraryErrorDomain code:MTLLibraryErrorCompileFailure userInfo:@{NSLocalizedDescriptionKey:failure}];
  return nil;
 }
 dispatch_data_t data=dispatch_data_create(metallib.bytes,metallib.length,nullptr,^{(void)metallib;});
 id<MTLLibrary> library=[(id<MTLDevice>)self newLibraryWithData:data error:error];
 if([library isKindOfClass:[NBLibrary class]]) {
  NBLibrary *nbLib=(NBLibrary *)library;
  nbLib.sourceText=source;
  nbLib.sourceCiHalfColor=m33HasCiHalfColorFlag(compArgs.UTF8String)?YES:NO;
 }""",
        "M33-1e:store_ci_half_color_on_NBLibrary",
    )
    return text


def patch_plugin_mm(text: str) -> str:
    # 1. M33-2a: Explicit NUL-terminated __TEXT,__cstring component ID (never adjacent to Rust &str)
    text = replace_once(
        text,
        "static std::string gCacheDirectory;",
        """static std::string gCacheDirectory;
// M33-2: Explicit NUL-terminated component ID in __TEXT,__cstring so live bundle probes never
// collide with non-NUL Rust &str literals in libnative_metal_bridge_gpu28.a.
__attribute__((used)) static const char kRedwoodMetalComponentId[] =
    "adrenometal-a4f768f6-pr79-pr84-pr86-pr88-pr89-nx789j-g33-v58";
__attribute__((used)) static const char *volatile kRedwoodMetalComponentIdRef = kRedwoodMetalComponentId;""",
        "M33-2a:nul_terminated_component_id",
    )
    # 2. M33-2b: Update wave banner to +G33-v58
    text = replace_once(
        text,
        "G24-v58+G25-v58+G26-v58 + m2v",
        "G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58 + m2v",
        "M33-2b:plugin_banner",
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

    # Snapshot clean pre-g33 (g32) NativeBridgeMetalFrontend.mm once, then patch idempotently
    PRE_G33_DIR.mkdir(parents=True, exist_ok=True)
    fe_dst = AM_DIR / "NativeBridgeMetalFrontend.mm"
    fe_snap = PRE_G33_DIR / "NativeBridgeMetalFrontend.mm"
    if not fe_snap.is_file():
        shutil.copy2(fe_dst, fe_snap)
    fe_old = fe_snap.read_text(encoding="utf-8")
    assert "m32ParseMslFunctionSignature" in fe_old, "Expected g32 M32 baseline in pre-g33 snapshot"
    fe_new = patch_frontend_mm(fe_old)
    assert "\r" not in fe_new
    write_if_changed(fe_dst, fe_new)
    fe_diff = "".join(difflib.unified_diff(
        fe_old.splitlines(keepends=True), fe_new.splitlines(keepends=True),
        fromfile="a/NativeBridgeMetalFrontend.mm", tofile="b/NativeBridgeMetalFrontend.mm", n=3,
    ))
    assert fe_diff.strip() and "\r" not in fe_diff
    PATCH_G33_FE_OUT.write_text(fe_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G33_FE_OUT} ({PATCH_G33_FE_OUT.stat().st_size:,} B)", flush=True)

    pl_old = (PRE_G27_DIR / "plugin" / "g1-RedwoodMetalPlugin.mm").read_text(encoding="utf-8")
    pl_new = patch_plugin_mm(pl_old)
    assert "\r" not in pl_new
    write_if_changed(WORK_ROOT / "g1-RedwoodMetalPlugin.mm", pl_new)
    pl_diff = "".join(difflib.unified_diff(
        pl_old.splitlines(keepends=True), pl_new.splitlines(keepends=True),
        fromfile="a/g1-RedwoodMetalPlugin.mm", tofile="b/g1-RedwoodMetalPlugin.mm", n=3,
    ))
    assert pl_diff.strip() and "\r" not in pl_diff
    PATCH_G33_PLUGIN_OUT.write_text(pl_diff, encoding="utf-8", newline="\n")
    print(f"Exported {PATCH_G33_PLUGIN_OUT} ({PATCH_G33_PLUGIN_OUT.stat().st_size:,} B)", flush=True)

    print("=== [BUILD] arm64e PAC00 Cross-Build + Bundle Link + Binary Verification ===", flush=True)
    BP_DIR.mkdir(parents=True, exist_ok=True)
    assert PRIMELIST_G22.is_file(), f"Missing G22 tiered primelist: {PRIMELIST_G22}"
    primelist_path = BP_DIR / "nx789j_ios26_g33.primelist"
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
        b"G11-v24+G12-v25+G13-v26+G14-v27+G19-v36r2+G20r3-v58+G21-v58+G22-v58+G23-v58+PR86+G24-v58+G25-v58+G26-v58+G27-v58+G28-v58+G29-v58+G30-v58+G31-v58+G32-v58+G33-v58",
        b"additionalCompilerArguments",
        b"reflectionForFunctionWithName:",
        b"initializePublicMetadata",
        b"coreimage::sampler",
        b"coreimage::destination",
        b"__ci_client_namespace__",
        b"unresolved reflection fn=",
        b"dataTypeDescription",
        EXPECTED_GPU17_RID.encode("ascii"),
        (EXPECTED_G33_COMP + "\x00").encode("ascii"),
    ):
        assert m in raw, f"Missing marker {m!r} in RedwoodMetal_gpu33"
        print(f"  marker OK: {m.rstrip(b'\\x00').decode('ascii')}")

    for k, expected in preserved.items():
        got = sha256_file(OUT_DIR / k)
        assert got == expected, f"{k} modified! {got} != {expected}"
    print(f"  preserved {len(preserved)} historical artifacts intact OK")

    print(f"Runtime ID = {EXPECTED_GPU17_RID} (ZERO cold gpu-prime!)")
    print(f"SHA256 RedwoodMetal_gpu33 = {sha256_file(OUT_BIN)} ({OUT_BIN.stat().st_size:,} B)")
    print("REDWOOD_METAL_GPU33_V58_BUILD_ALL_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
