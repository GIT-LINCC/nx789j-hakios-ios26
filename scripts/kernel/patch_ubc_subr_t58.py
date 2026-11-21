#!/usr/bin/env python3
"""Patch xnu-12377 bsd/kern/ubc_subr.c to guard NULL csb_csm_obj/csb_entitlements before ptrauth_sign_unauthenticated."""
from pathlib import Path

UBC = Path("/root/hakios-nx789j/xnu-12377/bsd/kern/ubc_subr.c")
BAK = Path("/root/hakios-nx789j/xnu-12377/bsd/kern/ubc_subr.c.t57.bak")

OLD_CSM = """#if HAS_APPLE_PAC
\tsigned_monitor_obj = ptrauth_sign_unauthenticated(
\t\ttmp_blob.csb_csm_obj,
\t\tptrauth_key_process_independent_data,
\t\tptrauth_blend_discriminator(&blob_ro->csb_csm_obj,
\t\tOS_PTRAUTH_DISCRIMINATOR("cs_blob.csb_csm_obj")));
#endif /* HAS_APPLE_PAC */"""

NEW_CSM = """#if HAS_APPLE_PAC
\tsigned_monitor_obj = (tmp_blob.csb_csm_obj == NULL) ? NULL :
\t    ptrauth_sign_unauthenticated(
\t\ttmp_blob.csb_csm_obj,
\t\tptrauth_key_process_independent_data,
\t\tptrauth_blend_discriminator(&blob_ro->csb_csm_obj,
\t\tOS_PTRAUTH_DISCRIMINATOR("cs_blob.csb_csm_obj")));
#endif /* HAS_APPLE_PAC */"""

OLD_ENT = """#if HAS_APPLE_PAC
\tsigned_entitlements = ptrauth_sign_unauthenticated(
\t\ttmp_blob.csb_entitlements,
\t\tptrauth_key_process_independent_data,
\t\tptrauth_blend_discriminator(&blob_ro->csb_entitlements,
\t\tOS_PTRAUTH_DISCRIMINATOR("cs_blob.csb_entitlements")));
#endif"""

NEW_ENT = """#if HAS_APPLE_PAC
\tsigned_entitlements = (tmp_blob.csb_entitlements == NULL) ? NULL :
\t    ptrauth_sign_unauthenticated(
\t\ttmp_blob.csb_entitlements,
\t\tptrauth_key_process_independent_data,
\t\tptrauth_blend_discriminator(&blob_ro->csb_entitlements,
\t\tOS_PTRAUTH_DISCRIMINATOR("cs_blob.csb_entitlements")));
#endif"""


def main():
    assert BAK.is_file(), f"missing backup {BAK}"
    src = BAK.read_text(encoding="utf-8")
    assert "void *signed_entitlements = NULL;" in src
    assert "hakios: crash cs_blob" in src, "expected cs_blob_cleanup guard in baseline ubc_subr.c"
    assert src.count(OLD_CSM) == 1, "OLD_CSM mismatch"
    assert src.count(OLD_ENT) == 1, "OLD_ENT mismatch"

    src = src.replace(OLD_CSM, NEW_CSM, 1)
    src = src.replace(OLD_ENT, NEW_ENT, 1)
    UBC.write_text(src, encoding="utf-8")
    print("PATCHED_UBC_SUBR_T58_OK")


if __name__ == "__main__":
    main()
