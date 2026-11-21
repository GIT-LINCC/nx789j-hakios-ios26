#!/usr/bin/env python3
"""Clone xnu-12377.121.6, apply dada + selected dodge + Linux fixes, and add multi-phone hakios_soc for NX789J."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
XNU = BASE / "xnu-12377"
DADA_PATCH = BASE / "repo/kernel/xnu-12377.121.6-dada.patch"
DODGE_PATCH = Path("/mnt/h/unixnu-refs/kusesad-1122_hackios-dodge/kernel/xnu-12377.121.6-dodge.patch")
SOC_H_SRC = BASE / "dodge-ref/soc/hakios_soc.h"


def run(cmd, cwd=None, check=True):
    print("+", " ".join(map(str, cmd)), flush=True)
    return subprocess.run(cmd, cwd=cwd, check=check)


def main():
    if not (XNU / "Makefile").is_file():
        if XNU.exists():
            shutil.rmtree(XNU)
        run([
            "git", "clone", "--depth", "1", "--branch", "xnu-12377.121.6",
            "https://github.com/apple-oss-distributions/xnu.git", str(XNU),
        ])

    # Apply dada base patch once
    marker = XNU / ".hakios_dada_applied"
    if not marker.exists():
        run(["git", "-C", str(XNU), "apply", "--whitespace=nowarn", str(DADA_PATCH)])
        marker.write_text("ok\n")

    # 1. Linux mawk escape fix in bsd/kern/makesyscalls.sh
    mksys = XNU / "bsd/kern/makesyscalls.sh"
    txt = mksys.read_text()
    if r"\(sy_call_t *\)" in txt:
        mksys.write_text(txt.replace(r"\(sy_call_t *\)", "(sy_call_t *)"))
        print("patched bsd/kern/makesyscalls.sh")

    # 2. Linux lseek(/dev/null) fix in SETUP/kextsymboltool/kextsymboltool.c
    kst = XNU / "SETUP/kextsymboltool/kextsymboltool.c"
    ktxt = kst.read_text()
    seek_old = "\tif (offset != lseek(fd, offset, SEEK_SET)) {\n\t\terr = kErrorDiskFull;\n\t} else {\n\t\terr = kErrorNone;\n\t}\n"
    seek_new = (
        "\tif (offset != lseek(fd, offset, SEEK_SET)) {\n"
        "\t\tstruct stat st;\n"
        "\t\tif (0 == fstat(fd, &st) && S_ISCHR(st.st_mode)) {\n"
        "\t\t\treturn kErrorNone;\n"
        "\t\t}\n"
        "\t\terr = kErrorDiskFull;\n"
        "\t} else {\n"
        "\t\terr = kErrorNone;\n"
        "\t}\n"
    )
    if "S_ISCHR" not in ktxt:
        assert seek_old in ktxt, "kextsymboltool seek_old not found"
        if "#include <sys/stat.h>" not in ktxt:
            assert "#include <sys/types.h>" in ktxt
            ktxt = ktxt.replace("#include <sys/types.h>", "#include <sys/types.h>\n#include <sys/stat.h>", 1)
        ktxt = ktxt.replace(seek_old, seek_new, 1)
        kst.write_text(ktxt)
        print("patched SETUP/kextsymboltool/kextsymboltool.c")

    # 3. Extract and apply clean non-S3910 hunks from dodge patch (skipping bsd/dev/hakios_soc.{c,h} and redwood_s3910*)
    keep_prefixes = (
        "diff --git a/bsd/conf/files ",
        "diff --git a/bsd/dev/redwood_adsp.c ",
        "diff --git a/bsd/dev/redwood_goodix.c ",
        "diff --git a/bsd/miscfs/ramfs/ramfs.c ",
        "diff --git a/libkern/libkern/c++/OSData.h ",
        "diff --git a/osfmk/vm/vm_shared_region.c ",
        "diff --git a/osfmk/vm/vm_shared_region_pager.c ",
    )
    dodge_lines = DODGE_PATCH.read_text().splitlines(keepends=True)
    sections = []
    cur = []
    for line in dodge_lines:
        if line.startswith("diff --git "):
            if cur:
                sections.append(cur)
            cur = [line]
        else:
            cur.append(line)
    if cur:
        sections.append(cur)

    dodge_marker = XNU / ".hakios_dodge_subset_applied"
    if not dodge_marker.exists():
        filtered = []
        for sec in sections:
            hdr = sec[0]
            if not any(hdr.startswith(p) for p in keep_prefixes):
                continue
            if hdr.startswith("diff --git a/bsd/conf/files "):
                # Keep only hakios_soc.c, skip redwood_s3910*.c
                new_sec = []
                for l in sec:
                    if l.startswith("+bsd/dev/redwood_s3910"):
                        continue
                    if l.startswith("@@ -112,6 +112,10 @@"):
                        new_sec.append("@@ -112,6 +112,7 @@ bsd/dev/redwood_input.c\tstandard\n")
                        continue
                    new_sec.append(l)
                filtered.extend(new_sec)
            elif hdr.startswith("diff --git a/libkern/libkern/c++/OSData.h "):
                # Handle separately for !defined(XNU_NO_TYPE_BUILTINS) || !XNU_NO_TYPE_BUILTINS
                continue
            else:
                filtered.extend(sec)

        subset_patch = BASE / "dodge-subset.patch"
        subset_patch.write_text("".join(filtered))
        run(["git", "-C", str(XNU), "apply", "--whitespace=nowarn", str(subset_patch)])
        dodge_marker.write_text("ok\n")
        print("applied dodge subset patch")

    # 4. OSData.h guard
    osdata_h = XNU / "libkern/libkern/c++/OSData.h"
    otxt = osdata_h.read_text()
    old_osdata = (
        "\t\tstatic_assert(XNU_NO_TYPE_BUILTINS || KALLOC_TYPE_IS_DATA_ONLY(T) || (acquisition == kValueNoCopy),\n"
        "\t\t    \"only plain data types can be contained (consider using OSValueObject)\");"
    )
    new_osdata = (
        "#if !defined(XNU_NO_TYPE_BUILTINS) || !XNU_NO_TYPE_BUILTINS\n"
        "\t\tstatic_assert(KALLOC_TYPE_IS_DATA_ONLY(T) || (acquisition == kValueNoCopy),\n"
        "\t\t    \"only plain data types can be contained (consider using OSValueObject)\");\n"
        "#endif"
    )
    if "#if !defined(XNU_NO_TYPE_BUILTINS)" not in otxt:
        assert old_osdata in otxt, "OSData.h static_assert block not found"
        osdata_h.write_text(otxt.replace(old_osdata, new_osdata, 1))
        print("patched libkern/libkern/c++/OSData.h")

    # 5. Copy hakios_soc.h and write multi-phone hakios_soc.c for NX789J + dada + dodge
    shutil.copy2(SOC_H_SRC, XNU / "bsd/dev/hakios_soc.h")
    hakios_soc_c = """/*
 * hakios_soc.c -- multi-device SM8750 hardware facts (nx789j, dada, dodge)
 *
 * Addresses verified against H:\\unixnu-refs\\device-dump\\nx789j-stock.dts
 * and device trees for dada / dodge.
 */

#include <mach/machine/vm_types.h>
#include <mach/machine.h>
#include <kern/startup.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <sys/types.h>

#include "hakios_soc.h"

const struct hakios_soc_facts hakios_soc_nx789j_facts = {
\t.name = "sm8750",
\t.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

\t.soc_base = 0x00400000UL,
\t.gic_dist = 0x16000000UL,
\t.gic_redist = 0x16080000UL,
\t.gic_redist_size = 0x200000UL,
\t.gic_redist_stride = 0x40000UL,

\t.cores = 8,
\t.core_shift = 8,

\t.smem_phys = 0x81d00000UL,
\t.smem_size = 0x200000UL,
\t.cmd_db_phys = 0x81c60000UL,
\t.adsp_phys = 0x03000000UL,
\t.adsp_memory = 0x9ee00000UL,
\t.adsp_memory_size = 0x03a80000UL,   /* nx789j-stock.dts: adspslpi_region@9ee00000 */
\t.ipcc_phys = 0x00406000UL,
\t.rsc_phys = 0x16520000UL,          /* rsc@16500000 drv-2 */

\t.ufs_hc_phys = 0x01d84000UL,
\t.apps_smmu_phys = 0x15000000UL,
\t.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dada_facts = {
\t.name = "sm8750",
\t.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

\t.soc_base = 0x00400000UL,
\t.gic_dist = 0x16000000UL,
\t.gic_redist = 0x16080000UL,
\t.gic_redist_size = 0x200000UL,
\t.gic_redist_stride = 0x40000UL,

\t.cores = 8,
\t.core_shift = 8,

\t.smem_phys = 0x81d00000UL,
\t.smem_size = 0x200000UL,
\t.cmd_db_phys = 0x81c60000UL,
\t.adsp_phys = 0x03000000UL,
\t.adsp_memory = 0x9ee00000UL,
\t.adsp_memory_size = 0x04580000UL,
\t.ipcc_phys = 0x00406000UL,
\t.rsc_phys = 0x16520000UL,

\t.ufs_hc_phys = 0x01d84000UL,
\t.apps_smmu_phys = 0x15000000UL,
\t.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dodge_facts = {
\t.name = "sm8750",
\t.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

\t.soc_base = 0x00400000UL,
\t.gic_dist = 0x16000000UL,
\t.gic_redist = 0x16080000UL,
\t.gic_redist_size = 0x200000UL,
\t.gic_redist_stride = 0x40000UL,

\t.cores = 8,
\t.core_shift = 8,

\t.smem_phys = 0x81d00000UL,
\t.smem_size = 0x200000UL,
\t.cmd_db_phys = 0x81c60000UL,
\t.adsp_phys = 0x03000000UL,
\t.adsp_memory = 0x9ee00000UL,
\t.adsp_memory_size = 0x05080000UL,
\t.ipcc_phys = 0x00406000UL,
\t.rsc_phys = 0x16520000UL,

\t.ufs_hc_phys = 0x01d84000UL,
\t.apps_smmu_phys = 0x15000000UL,
\t.aoss_phys = 0x0c300000UL,
};

static const struct hakios_soc_device hakios_devices[] = {
\t{
\t\t.name = "nx789j",
\t\t.model = "nubia RedMagic 10 Pro (NX789J)",
\t\t.facts = &hakios_soc_nx789j_facts,
\t\t.panel_width = 1216, .panel_height = 2688,
\t\t.touch_chip = "GT9916",
\t\t.gpu_model = "Adreno830v2",
\t\t.project = "NX789J",
\t},
\t{
\t\t.name = "dodge",
\t\t.model = "OnePlus 13 (PJZ110)",
\t\t.facts = &hakios_soc_dodge_facts,
\t\t.panel_width = 1440, .panel_height = 3168,
\t\t.touch_chip = "S3910",
\t\t.gpu_model = "Adreno830v2",
\t\t.project = "23821",
\t},
\t{
\t\t.name = "dada",
\t\t.model = "Xiaomi 15",
\t\t.facts = &hakios_soc_dada_facts,
\t\t.panel_width = 1200, .panel_height = 2670,
\t\t.touch_chip = NULL,
\t\t.gpu_model = NULL,
\t\t.project = NULL,
\t},
};

static const char *hakios_soc_device_name;
static const struct hakios_soc_facts *hakios_soc_current;
static bool hakios_soc_read;

static const char *
hakios_soc_read_device_type(void)
{
\tDTEntry entry;
\tvoid const *value = NULL;
\tunsigned int size = 0;

\tif (kSuccess != SecureDTLookupEntry(0, "/arm-io", &entry))
\t\treturn NULL;
\tif (kSuccess != SecureDTGetProperty(entry, "device_type", &value, &size))
\t\treturn NULL;
\tif (value == NULL || size == 0 || size > 63)
\t\treturn NULL;

\tstatic char buf[64];
\tmemcpy(buf, value, size);
\tbuf[size] = '\\0';
\treturn buf;
}

__startup_func
static void
hakios_soc_init(void)
{
\tif (hakios_soc_read)
\t\treturn;
\thakios_soc_read = true;

\tconst char *name = hakios_soc_read_device_type();
\tif (name == NULL) {
\t\tif (PE_parse_boot_argn("nx789j", NULL, 0) != 0)
\t\t\tname = "nx789j";
\t\telse if (PE_parse_boot_argn("dada", NULL, 0) != 0)
\t\t\tname = "dada";
\t\telse if (PE_parse_boot_argn("dodge", NULL, 0) != 0)
\t\t\tname = "dodge";
\t}

\tif (name != NULL) {
\t\tfor (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
\t\t\tif (strcmp(hakios_devices[i].name, name) == 0) {
\t\t\t\thakios_soc_device_name = hakios_devices[i].name;
\t\t\t\thakios_soc_current = hakios_devices[i].facts;
\t\t\t\tprintf("hakios: this is the %s (%s)\\n", hakios_soc_device_name,
\t\t\t\t    hakios_devices[i].model);
\t\t\t\treturn;
\t\t\t}
\t\t}
\t\tprintf("hakios: unknown device \\"%s\\": no hardware facts for it\\n", name);
\t\treturn;
\t}

\tprintf("hakios: no device identity in the device tree\\n");
}

const char *
hakios_soc_device(void)
{
\thakios_soc_init();
\treturn hakios_soc_device_name;
}

const struct hakios_soc_facts *
hakios_soc_facts(void)
{
\thakios_soc_init();
\treturn hakios_soc_current;
}

bool
hakios_soc_is_sm8750(void)
{
\thakios_soc_init();
\treturn hakios_soc_current != NULL && strcmp(hakios_soc_current->name, "sm8750") == 0;
}

const struct hakios_soc_device *
hakios_soc_device_info(void)
{
\thakios_soc_init();
\tif (hakios_soc_device_name == NULL)
\t\treturn NULL;
\tfor (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++)
\t\tif (strcmp(hakios_devices[i].name, hakios_soc_device_name) == 0)
\t\t\treturn &hakios_devices[i];
\treturn NULL;
}
"""
    (XNU / "bsd/dev/hakios_soc.c").write_text(hakios_soc_c)
    print("STEP5_PREPARE_XNU_OK")


if __name__ == "__main__":
    main()
