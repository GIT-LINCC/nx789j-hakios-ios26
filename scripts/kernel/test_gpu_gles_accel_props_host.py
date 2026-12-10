#!/usr/bin/env python3
"""Host ASan+LSan+strict-UBSan verification for IOAcceleratorES::setProperties
(OpenGL ES AppleMetalGLRenderer publication & metal=1 rollback semantics).

Extracts the real IOAcceleratorES::setProperties implementation verbatim from
patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp and compiles it
under dual compilers (clang++ + g++) with -fsanitize=address,undefined
-fno-sanitize-recover=all against a minimal IOKit C++ harness.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"


def pick_cxxs() -> list[str]:
    out: list[str] = []
    for cand in ("clang++-18", "clang++", "g++"):
        p = shutil.which(cand)
        if p:
            real = str(Path(p).resolve())
            if all(str(Path(x).resolve()) != real for x in out):
                out.append(p)
    if not out:
        p = shutil.which("c++")
        if p:
            out.append(p)
    assert out, "No host C++ compiler found"
    return out


def extract_accel_block(src_text: str) -> str:
    start = src_text.index("#define kAcceleratorPluginNameKey")
    end = src_text.index("static void\npublishAccelerator(")
    return src_text[start:end]


def gate1_static_and_lf() -> str:
    print("[1/2] Checking pure LF (CR=0), boot-arg gate, and libGFXShared property keys...")
    raw = FB_CPP.read_bytes()
    assert b"\r" not in raw, f"CR byte found in {FB_CPP}"
    txt = raw.decode("utf-8")

    for sym in (
        'kAcceleratorPluginNameKey            "MetalPluginName"',
        'kAcceleratorPluginClassNameKey       "MetalPluginClassName"',
        'kAcceleratorGLESMetalBundleNameKey   "IOGLESMetalBundleName"',
        'kAcceleratorGLESBundleNameKey        "IOGLESBundleName"',
        'kAcceleratorGLESDefaultUseMetalKey   "IOGLESDefaultUseMetal"',
        'kAcceleratorDefaultGLESMetalBundle   "AppleMetalGLRenderer"',
    ):
        assert sym in txt, f"Missing expected definition: {sym}"

    # Verify zero new boot-args added around publishAccelerator
    pub_idx = txt.index("publishAccelerator(")
    pub_block = txt[pub_idx : pub_idx + 900]
    boot_args = re.findall(r'PE_parse_boot_argn\("([^"]+)"', pub_block)
    assert boot_args == ["metal"], f"Unexpected boot-args in publishAccelerator: {boot_args}"

    block = extract_accel_block(txt)
    assert "IOAcceleratorES::setProperties" in block
    assert "acceleratorKeyIsString" in block and "acceleratorKeyIsBool" in block
    print("  PASS: static hygiene, pure LF, and single metal=1 boot-arg verified")
    return block


HARNESS_HEAD = r"""
#include <cassert>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#define APPLE_KEXT_OVERRIDE override
#define OSDeclareDefaultStructors(cls)
#define OSDefineMetaClassAndStructors(cls, sup)

using IOReturn = int;
static constexpr IOReturn kIOReturnSuccess     = 0;
static constexpr IOReturn kIOReturnBadArgument = -536870206;
static constexpr IOReturn kIOReturnUnsupported = -536870201;
static constexpr IOReturn kIOReturnNoMemory    = -536870211;

static std::vector<std::string> g_logs;
static bool g_fail_set_property = false;

static void proc_selfname(char *buf, int len) {
    snprintf(buf, static_cast<size_t>(len), "metal_props");
}

static void IOLog(const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    g_logs.emplace_back(tmp);
}

struct OSObject {
    virtual ~OSObject() = default;
    virtual void release() { delete this; }
};

struct OSSymbol : OSObject {
    std::string s;
    explicit OSSymbol(std::string v) : s(std::move(v)) {}
    bool isEqualTo(const char *c) const { return s == c; }
    const char *getCStringNoCopy() const { return s.c_str(); }
};

struct OSString : OSObject {
    std::string s;
    explicit OSString(std::string v) : s(std::move(v)) {}
    bool isEqualTo(const char *c) const { return s == c; }
    unsigned int getLength() const { return static_cast<unsigned int>(s.size()); }
    const char *getCStringNoCopy() const { return s.c_str(); }
};

struct OSBoolean : OSObject {
    bool v;
    explicit OSBoolean(bool b) : v(b) {}
    bool getValue() const { return v; }
};

struct OSNumber : OSObject {
    uint32_t n;
    explicit OSNumber(uint32_t x) : n(x) {}
};

struct OSDictionary : OSObject {
    std::vector<std::pair<OSObject *, OSObject *>> entries;
    ~OSDictionary() override {
        for (auto &kv : entries) {
            delete kv.first;
            delete kv.second;
        }
    }
    void set(OSObject *k, OSObject *v) { entries.emplace_back(k, v); }
    unsigned int getCount() const { return static_cast<unsigned int>(entries.size()); }
    OSObject *getObject(const OSSymbol *k) const {
        for (const auto &kv : entries) {
            auto *ks = dynamic_cast<const OSSymbol *>(kv.first);
            if (ks && ks->s == k->s) return kv.second;
        }
        return nullptr;
    }
};

struct OSCollectionIterator : OSObject {
    const OSDictionary *d;
    size_t idx = 0;
    explicit OSCollectionIterator(const OSDictionary *dict) : d(dict) {}
    static OSCollectionIterator *withCollection(const OSDictionary *dict) {
        return new OSCollectionIterator(dict);
    }
    void reset() { idx = 0; }
    OSObject *getNextObject() {
        if (idx >= d->entries.size()) return nullptr;
        return d->entries[idx++].first;
    }
};

#define OSDynamicCast(cls, obj) dynamic_cast<cls *>(obj)

struct IOService : OSObject {
    std::map<std::string, std::string> props;

    bool setProperty(const OSSymbol *k, OSObject *v) {
        if (g_fail_set_property) return false;
        if (auto *sv = dynamic_cast<OSString *>(v)) {
            props[k->s] = "str:" + sv->s;
            return true;
        }
        if (auto *bv = dynamic_cast<OSBoolean *>(v)) {
            props[k->s] = bv->getValue() ? "bool:true" : "bool:false";
            return true;
        }
        return false;
    }
    bool setProperty(const char *k, const char *v) {
        if (g_fail_set_property) return false;
        props[k] = std::string("str:") + v;
        return true;
    }
    void removeProperty(const OSSymbol *k) { props.erase(k->s); }
    void removeProperty(const char *k) { props.erase(k); }
    virtual IOReturn setProperties(OSObject *properties) { (void)properties; return kIOReturnUnsupported; }
};
"""

HARNESS_MAIN = r"""
static OSDictionary *make_dict() { return new OSDictionary(); }

int main() {
    IOAcceleratorES accel;

    /* 1. metal=0 gate: refuses everything without mutating registry */
    gAcceleratorTakesProperties = false;
    {
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        assert(accel.setProperties(d) == kIOReturnUnsupported);
        assert(accel.props.empty());
        delete d;
    }

    /* 2. metal=1 + NULL / empty dict -> kIOReturnBadArgument */
    gAcceleratorTakesProperties = true;
    assert(accel.setProperties(nullptr) == kIOReturnBadArgument);
    {
        auto *d = make_dict();
        assert(accel.setProperties(d) == kIOReturnBadArgument);
        delete d;
    }

    /* 3. Exact /redwood/bin/metal_props on RedwoodMetal NativeAdrenoMetalDevice call:
     *    publishes MetalPluginName, MetalPluginClassName, AND auto-syncs IOGLESMetalBundleName=AppleMetalGLRenderer.
     *    Must NOT publish IOGLESBundleName so libGFXShared takes AppleMetalGLRenderer unconditionally. */
    {
        g_logs.clear();
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d->set(new OSSymbol("MetalPluginClassName"), new OSString("NativeAdrenoMetalDevice"));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props.size() == 3);
        assert(accel.props["MetalPluginName"] == "str:RedwoodMetal");
        assert(accel.props["MetalPluginClassName"] == "str:NativeAdrenoMetalDevice");
        assert(accel.props["IOGLESMetalBundleName"] == "str:AppleMetalGLRenderer");
        assert(accel.props.count("IOGLESBundleName") == 0);
        bool saw_metal_log = false, saw_gles_log = false;
        for (const auto &l : g_logs) {
            if (l.find("MetalPluginName = RedwoodMetal") != std::string::npos) saw_metal_log = true;
            if (l.find("IOGLESMetalBundleName = AppleMetalGLRenderer") != std::string::npos) saw_gles_log = true;
        }
        assert(saw_metal_log && saw_gles_log);
    }

    /* 4. Independent GLES hot-disable (IOGLESMetalBundleName="") keeps Metal intact */
    {
        auto *d = make_dict();
        d->set(new OSSymbol("IOGLESMetalBundleName"), new OSString(""));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props.count("IOGLESMetalBundleName") == 0);
        assert(accel.props["MetalPluginName"] == "str:RedwoodMetal");
        assert(accel.props["MetalPluginClassName"] == "str:NativeAdrenoMetalDevice");
    }

    /* 5. Re-enable GLES directly + test IOGLESBundleName & IOGLESDefaultUseMetal (OSBoolean + "" removal) */
    {
        auto *d = make_dict();
        d->set(new OSSymbol("IOGLESMetalBundleName"), new OSString("AppleMetalGLRenderer"));
        d->set(new OSSymbol("IOGLESBundleName"), new OSString("LegacyGL"));
        d->set(new OSSymbol("IOGLESDefaultUseMetal"), new OSBoolean(true));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props["IOGLESMetalBundleName"] == "str:AppleMetalGLRenderer");
        assert(accel.props["IOGLESBundleName"] == "str:LegacyGL");
        assert(accel.props["IOGLESDefaultUseMetal"] == "bool:true");

        auto *d2 = make_dict();
        d2->set(new OSSymbol("IOGLESBundleName"), new OSString(""));
        d2->set(new OSSymbol("IOGLESDefaultUseMetal"), new OSString(""));
        assert(accel.setProperties(d2) == kIOReturnSuccess);
        delete d2;
        assert(accel.props.count("IOGLESBundleName") == 0);
        assert(accel.props.count("IOGLESDefaultUseMetal") == 0);
    }

    /* 6. Exact metal_props off (MetalPluginName="", MetalPluginClassName=""): auto-removes IOGLESMetalBundleName */
    {
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString(""));
        d->set(new OSSymbol("MetalPluginClassName"), new OSString(""));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props.empty());
    }

    /* 7. Explicit IOGLESMetalBundleName="" alongside MetalPluginName="RedwoodMetal" suppresses auto-sync */
    {
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d->set(new OSSymbol("IOGLESMetalBundleName"), new OSString(""));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props["MetalPluginName"] == "str:RedwoodMetal");
        assert(accel.props.count("IOGLESMetalBundleName") == 0);
    }

    /* 8. Explicit override alongside MetalPluginName="RedwoodMetal" wins */
    {
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d->set(new OSSymbol("IOGLESMetalBundleName"), new OSString("CustomGLESBundle"));
        assert(accel.setProperties(d) == kIOReturnSuccess);
        delete d;
        assert(accel.props["IOGLESMetalBundleName"] == "str:CustomGLESBundle");
    }

    /* 9. Atomic whole-dict refusal on unknown key or wrong value type (ZERO partial mutations!) */
    {
        accel.props.clear();
        auto *d_unk = make_dict();
        d_unk->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d_unk->set(new OSSymbol("UnauthorizedKey"), new OSString("evil"));
        assert(accel.setProperties(d_unk) == kIOReturnUnsupported);
        delete d_unk;
        assert(accel.props.empty());

        auto *d_badstr = make_dict();
        d_badstr->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d_badstr->set(new OSSymbol("IOGLESMetalBundleName"), new OSBoolean(true));
        assert(accel.setProperties(d_badstr) == kIOReturnBadArgument);
        delete d_badstr;
        assert(accel.props.empty());

        auto *d_badbool = make_dict();
        d_badbool->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        d_badbool->set(new OSSymbol("IOGLESDefaultUseMetal"), new OSString("true"));
        assert(accel.setProperties(d_badbool) == kIOReturnBadArgument);
        delete d_badbool;
        assert(accel.props.empty());

        auto *d_num = make_dict();
        d_num->set(new OSSymbol("IOGLESDefaultUseMetal"), new OSNumber(1));
        assert(accel.setProperties(d_num) == kIOReturnBadArgument);
        delete d_num;
        assert(accel.props.empty());

        auto *d_nonsym = make_dict();
        d_nonsym->set(new OSString("MetalPluginName"), new OSString("RedwoodMetal"));
        assert(accel.setProperties(d_nonsym) == kIOReturnUnsupported);
        delete d_nonsym;
        assert(accel.props.empty());
    }

    /* 10. setProperty OOM returns kIOReturnNoMemory cleanly without leaking iterator */
    {
        g_fail_set_property = true;
        auto *d = make_dict();
        d->set(new OSSymbol("MetalPluginName"), new OSString("RedwoodMetal"));
        assert(accel.setProperties(d) == kIOReturnNoMemory);
        delete d;
        g_fail_set_property = false;
    }

    puts("GLES_ACCEL_PROPS_ASAN_PASS");
    return 0;
}
"""


def gate2_dual_compiler_asan_ubsan(accel_block: str) -> None:
    cxxs = pick_cxxs()
    print(f"[2/2] Running dual-compiler ASan+LSan+strict-UBSan tests ({', '.join(Path(c).name for c in cxxs)})...")
    full_cpp = HARNESS_HEAD + "\n" + accel_block + "\n" + HARNESS_MAIN
    with tempfile.TemporaryDirectory(prefix="gles_accel_host_") as td:
        src = Path(td) / "t_gles_accel.cpp"
        src.write_text(full_cpp, encoding="utf-8")
        for cxx in cxxs:
            exe = Path(td) / f"t_gles_accel_{Path(cxx).name}"
            flags = ["-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror"]
            if os.name != "nt":
                flags += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
            subprocess.run([cxx, *flags, str(src), "-o", str(exe)], check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True)
            assert r.returncode == 0, f"Failed under {cxx}:\n{r.stdout}\n{r.stderr}"
            assert "GLES_ACCEL_PROPS_ASAN_PASS" in r.stdout
            print(f"  PASS [{Path(cxx).name}]: all 10 IOAcceleratorES::setProperties scenarios passed (0 leaks, 0 UB)")


def main() -> int:
    block = gate1_static_and_lf()
    gate2_dual_compiler_asan_ubsan(block)
    print("TEST_GLES_ACCEL_PROPS_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
