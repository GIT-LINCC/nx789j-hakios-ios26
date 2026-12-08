#!/usr/bin/env python3
"""Deploy NX789J trial-d onto slot A with strict readback verification and single-trial GPT fallback."""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from slot_retry import SECTOR, single_trial, validate  # noqa: E402

SERVICE = 'android.hardware.boot.IBootControl/default'
DEFAULT_BACKUP = Path('./work/backup')
SLOT_A_PARTITION_BYTES = 96 * 1024 * 1024
ALLOWED_SLOT_A_PARTITIONS = frozenset({'boot_a', 'vendor_boot_a'})
REBOOT_FALLBACK_QUERY = 'sync; svc power reboot || reboot'
DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S = 15.0
DEFAULT_ADB_RETRIES = 4
MAX_ADB_RETRIES = 8
DEFAULT_POST_WRITE_SETTLE_S = 0.5
ADB_READY_QUERY = 'echo ADB_READY'
GPT_READ_BYTES = 34 * SECTOR
VERIFIED_DUALBOOT_V9_BOOT_B_SHA = 'fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866'
RETIRED_STALE_BOOT_B_SHA = 'eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639'
EXPECTED_B = {
    'boot_b': '0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da',
    'vendor_boot_b': '9e0c14b0446db42e7710b93eee881d9e2cc50aaa1a290f39566898ca4b9602b5',
}
KNOWN_BOOT_B_SHA_LABELS = {
    VERIFIED_DUALBOOT_V9_BOOT_B_SHA: 'nx789j-live-dualboot-v9',
    EXPECTED_B['boot_b']: 'factory-stock-android',
    RETIRED_STALE_BOOT_B_SHA: 'legacy-t134v4-stale-retired',
}
FORBIDDEN_WRITE_TARGETS = (
    'boot_b',
    'vendor_boot_b',
    '/dev/block/sdf',
    'block/sdf',
    'modemst1',
    'modemst2',
    'fsg',
    'fsc',
    'ztecfg',
    '/dev/block/sda',
    '/dev/block/sdb',
    '/dev/block/sdc',
    '/dev/block/sdd',
)
TRANSIENT_ADB_ERROR_MARKERS = (
    'device offline',
    'device not found',
    'protocol fault',
    'error: closed',
    'connection reset',
    'broken pipe',
    'cannot connect',
    'daemon not running',
    'no devices/emulators found',
    'device still authorizing',
    'transport closed',
    'device inaccessible',
)
RE_ADB_SERIAL_NOT_FOUND = re.compile(r"device\s+['\"]?[^\s'\"]+['\"]?\s+not\s+found", re.IGNORECASE)
ALLOWED_PRIOR_A = {
    'boot_a': {
        '675067065b91bac30e625a24593864bfceaf14065b8e6c09fede2ca27f00b3f3',  # stock backup
        '300e5b6ebf84e8053f788878aeac68a66736ceb7cfa4419d6ca5de516d1cbc38',  # trial-b/c padded boot.img
        'ef42cfcfb662528b7ff76da14c940d04a616d43dd488061a4545661d168abbfd',  # trial-x padded boot.img
        '8dcec89ce864b79c311fed2582e401be7f470611d4422f8b64a5361f39599224',  # hakios stage1 trial-01 padded boot.img
        '2ed5fbe71845790cbb5d5fd007f916b2f6308cd58a1ea22e7af8b08f8735369c',  # hakios stage1 fixed trial-02 padded boot.img
        '33d771b192d747db8d37187e73449bfdbeebab1da81323de9038c459a941a03c',  # hakios stage1 trial-03 padded boot.img
        'fe5d62dff98806fcfc2459a99f46929f87263ccb530d63d2d21202b2739f5927',  # hakios stage1 trial-04 padded boot.img
        'e7d2077a3d05a147910e76ba5d4c0488ad3305b64c04512bc283d49818ec87c7',  # hakios stage2 trial-05 usb padded boot.img
        '8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038',  # hakios stage2 trial-06 golden padded boot.img
        '54551bf7c173b12384327934af644337736f6be63d3186c7187018646d44e75a',  # hakios stage2 trial-06 partial write over trial-05 tail
    },
    'vendor_boot_a': {
        '77669b7d60dd9ec28c1c6e51719d545330d657597a68cab6aa0979dee621f0ae',  # stock backup
        '55f845ab13736c34581870a4ad8043fe273220cfcf7b8f41dcfa2597c9afc75b',  # trial-c vendor_boot.img
        '0bc8c1111ad2e83a372639d23a8fb7a93ad0973c72a6dff00df016820ba8ac4f',  # trial-d vendor_boot.img
        'e9124b6bb596b0207d981364526e137ab566b8e8e2a1c169a955e5bd5bec4d7a',  # trial-e vendor_boot.img
        '2b6e2994f07aa1d07f54f830a85acdc6121b38871cecf0332c7bc041992e6f51',  # trial-f vendor_boot.img
        '00c5e017b355edec35b853016d79bf2e6e1f55db7b4db27d552affc0b4b5881a',  # trial-g vendor_boot.img
        '92f90ef975df5dfc0f87b2d919113be8ed3da00bce444641e6c5b03d362741d6',  # trial-h vendor_boot.img
        'bfce3cf9922486a9bd39aaadb3ae4e0db03bda7294f506485f514e3fefad045d',  # trial-i vendor_boot.img
        '724f6c38e266ab570351b3283c8c6d3e60143c6d39472d1e61a626e45fc688e7',  # trial-j vendor_boot.img
        'b5a23107aa3896214f6cd480611fb4f9801ed04e993c50715cc765ccafed29fd',  # trial-k vendor_boot.img
        '2928513ccf184d42dcf6e7dd000d74cb4527997880220560fc24a76d6ad868fd',  # trial-l vendor_boot.img
        'c447aecbb42e6ff4a669a93e74019e8ca7bc3f552bc64a6c83c5a3fae5eb59e4',  # trial-m vendor_boot.img
        '9007a8671178fb0f229f09e5a2df860278016699dd7e93977c72e5fcb04fd711',  # trial-n vendor_boot.img
        'c6575e8b68ac06ea8f76b1def0d03b6a152b10f89fd54f6f190f411f450382d3',  # trial-o vendor_boot.img
        '9c37955b3a93a04fea33f321ca6c8d5022185fbbc431a5db433dfe7faabea33c',  # trial-p vendor_boot.img
        'b4e0d4f2f3fd84572394d49198e645c9760fcb8072edb08a89a7e96ad19fb300',  # trial-q vendor_boot.img
        'a08ae64f973e1b96976cf02b400a682ac970ebf8339906fb5327f50ee9169170',  # trial-r vendor_boot.img
        'dced5a424c57a91ef658ab74b7377133b141796cd7f2a3da481d2cf133c60583',  # trial-s vendor_boot.img
        'c3cab017f218be38e16cba56c6cf4d918cbd98698f9ce8e2e27d8ec1241fa8ed',  # trial-t vendor_boot.img
        'a2d6131b9c98a0a987c73da01d0e5aa322f4b5c22565f16c15b6d7b9cf398d5e',  # trial-u vendor_boot.img
        'd9122dadfaa409a05b11accbce37ac44d182f5d1dcb3cea1f869a3232b528050',  # trial-v vendor_boot.img
        'db70c98d2711f46aeee34f8639fb6b7e101c215f1d08c083669aacbfc14090a5',  # trial-w/x vendor_boot.img
        '2263b69c9a54c63dff884fabb365ced1bb09c03d9a5325ffbe0ae8018b449860',  # hakios stage1 fixed pac-oneshot vendor_boot.img
        '9973426f0b14b91b5ad234d591b56033bb04ff6446f8e9a2eca2245fc853bdd8',  # hakios stage1 trial-03 pac-oneshot vendor_boot.img
        'b2107a90a0c0c4099282eae6cbb39a0a7a3445ca77378b590fc8b1e704a4d740',  # hakios stage1 trial-04 pac-oneshot vendor_boot.img
        '648e0e112ad70651a3ecd6ac8a661a980c655cc7ff873f4e8c8574edcb41f783',  # hakios stage2 trial-06 dsu vendor_boot.img
        '170f08b68bf2cabe58a02fe875c44f96fc65510d28386df14f0ad2b039a50dbc',  # hakios stage2 trial-07 dsu ufshci vendor_boot.img
        'b111696df90a0746e0d4ec804128523d4f764fd3cbb2ebe0a805e9595639fe61',  # hakios stage2 trial-08 dsu sm8750-smmu vendor_boot.img
        'e5065c1e1311cdeaa280696c98a2dee441ca3b107147cb74579d59643bccdfd9',  # hakios stage2 trial-09 dsu ufshci-fix vendor_boot.img
        '81db6ede9cc405dd181530f0005ee6064e698afb4cce018c2f77609db08e0e7e',  # hakios stage2 trial-10 dsu scm-sdi-reset-fix vendor_boot.img
        '3895c00c65f12ac53ae2523af652576119e6a1a8b2494a11f9f983d74c56aec0',  # hakios stage2 trial-11 dsu skip-logdump-gop vendor_boot.img
        '0246686b4111d59ff175bccb11deef87a1b8a785b657f5391b1c18e54020a2c1',  # hakios stage2 trial-12 dsu cold-reset-rb-diag vendor_boot.img
        '7c5154f1a80b79fc818f2fe65027b2e7e659369ced37b58b3cfb1e396022a830',  # hakios stage2 trial-13 dsu wdt-1s-warm-reset vendor_boot.img
        '81717e892a16b79d09671a4fb226caf09582ad95679e2f79b230187d1fd39677',  # hakios stage2 trial-14 dsu persona-bypass vendor_boot.img
        '806bbc389a490a7d9636dd5212a8b2758ac02c817eeb364af844ff9ddd6b1b42',  # hakios stage2 trial-15 dsu lsd-um-dlopen vendor_boot.img
        '3e497e62a5b3a4eee5a5ff558606e6c87f2fe0a066b8b42dd1d471856749bbb8',  # hakios stage2 trial-16 dsu inject-um-daemons vendor_boot.img
        'd43659036bba52d99e40f280be6b43b3c6df525b1c6682126a96a33d66b223d0',  # hakios stage2 trial-17 dsu minimal-13-daemons vendor_boot.img
        '0ea50d621d6a22f5cf6cb647e99f1b97a3846839fe18e34fc22e5f4eac3f2086',  # hakios stage2 trial-18 dsu unblocker-persona-mc vendor_boot.img
        '9dbe4390b49bd0550e9677b59da9724fd9a8a809f6877f54008cd3f369037203',  # hakios stage2 trial-19 ls/posterboard diagnostics vendor_boot.img
        'edb3bd4de2fc9595b1d2a42c88558346a9ad2cb5b169cfe378386a7940b01e22',  # hakios stage2 trial-20 empty-arr persona + installd diag + silent sb vendor_boot.img
        'd12398fe3dc7e5840afb30c320f9d0522a5cf8dc49130ff3a2e53b283f579c8c',  # hakios stage2 trial-21 lsd+installd MI hooks + quiet PB vendor_boot.img
        'a52dc668343b0ec61a52f0896b42dc238113010839a6e3002ffe0a4d2bd17d97',  # hakios stage2 trial-22 synthetic personal persona vendor_boot.img
        'a14eb9fbc3e390e5a65f251e5b97e1ef152ee56aed1a893652bc24a240af2d69',  # hakios stage2 trial-23 SBRendererService CPU + CollectionsPoster 7565 + WidgetRenderer UI fixes vendor_boot.img
        'c6499b102a1213078db058f6a93b81a590b6bc86aca605b9482c716d35a59e13',  # hakios stage2 trial-24 SBIconImageView CGImage + RBLayer CPU fallback + ICR_FORCE_OLD_LOOK + finger touch vendor_boot.img
        '8d4c5f0fb5da3eac838db555ccb65439764635117081172313bcf414c90c6386',  # hakios stage2 trial-25 GT9916 Task Table[4] switch + THP fallback + RBLayer/SBIcon fix vendor_boot.img
        'cea9f95a2562a92e98d91555524c1bf0c98dfb20419610af018e44d2a5e1e18e',  # hakios stage2 trial-26 dadagpu=6 + NX789J gen8 fw + caenv flatten/backdrop test vendor_boot.img
        'f0b1921b8d8ce9298c2253870fd7fe81a8c1208bbc15ea43e207c4d4a12e33d6',  # hakios stage2 trial-27 gpu2 RedwoodMetal + vktest + mtltest vendor_boot.img
        '300618a0a49f08837571018295184def5b0bd0b64a0efd628f9186453666797e',  # hakios stage2 trial-28 bind QuartzCore.framework/default.metallib + RedwoodMetal vendor_boot.img
        '4d95f9857379a3a4fe5db354f48bbb0e9bc2dc114f3aeb8c30ea97942b4056e8',  # hakios stage2 trial-29 11 frameworks metallib overlay + RedwoodMetal vendor_boot.img
        '60de5455f6de890122fbc3329f0b6b37b362f41ef5b3f40d862eef8964242b2b',  # hakios stage2 trial-30 pandora_tu_debug=sysmem,nocb + pandora_m2v_padded=shadow vendor_boot.img
        '28a499731b800f5cf68d3378946d74f53330cd023cc0c3a7b8801d33f7d8cb8d',  # hakios stage2 trial-31 exclude iconservicesagent + ICR_FORCE_OLD_LOOK=1 vendor_boot.img
        'b5059def0937cb903c914030140a254cfa0d4e61c33b6c7c71605022fee30b79',  # hakios stage2 trial-32 surf_keep_b3a8=1 preserve 2-plane XR10 surface vendor_boot.img
        'a6115af5521fdc930ddf3d2b7cb5a194a2335579be26556b8156de62332c80f7',  # hakios stage2 trial-33 usb cdc console + screenshot + surf_keep_b3a8=1 vendor_boot.img
        'd65f24a73770ecd59cebe2f523fab5f9cf19ded40e3224d002821c51d6c9714c',  # hakios stage2 trial-34 IconRendering + 35 metallib overlays + no auto-reboot + usb prio vendor_boot.img
        'fb659989e0ddc6d0a76e0db6d891709fb2b7d140961160057bf8c9abb52997c4',  # hakios stage2 trial-35 120Hz DPU/DSI + active scanout USB screenshot vendor_boot.img
        '6e88fd0b4362e6ff2d3e9a68cd791bf5796469798a7a87dc9d8c3da19feaafdb',  # hakios stage2 trial-36 SM8750 RPMh SoC fallback + VSYNC 0x7ffffu mask vendor_boot.img
        '9c83d843d651d266365f0b0e8110be95da0789400952205a1bd34eb68a512ee9',  # hakios stage2 trial-37 SM8750 RPMh RSC v3.0 dada=true + TCS IRQ vendor_boot.img
        'a7b53feec9baee21bed191724faf1f7bbc5997bb3bf24749c1dc3a318f0f56ef',  # hakios stage2 trial-38 GMEM nocb + 4-core scanout + sel 58 + bin 0xe8 vendor_boot.img
        'd7ad7654137a1d88455a79bb796d81823f8602884ccf39fcc9d014c6e36589a0',  # hakios stage2 trial-39 vendor_boot.img
        '941934e0931b2fd9b981032c24ead9e7a85d703c873da7d1b822a7409a2883f2',  # hakios stage2 trial-40 vendor_boot.img
        '796d3ea6993309b6c363d13381dc00bd7b6e1166af8a73bafebb95782663755f',  # hakios stage2 trial-41 vendor_boot.img
        '2f5bc86c5c622841dea5d020d92e25dff6981a279cb0559fc33d7b185624a55f',  # hakios stage2 trial-42 vendor_boot.img
        'c66bedbd241c975cf7569c4713dcfe6bf9941ce60cbae81e51e592b65f36d641',  # hakios stage2 trial-43 vendor_boot.img
        'd89759e2270e03e87834c010d60e5cf7b25e8a841ffdefb1b6085c4558447990',  # hakios stage2 trial-44 vendor_boot.img
        '80ce47259b10d8873e1902a7d15ec25aa5d985361fbcdd818679b301d5fb892b',  # hakios stage2 trial-45 vendor_boot.img
        '085e1f770448f98e31d234e71eb20c073964e0a156d2b19126108838dc754368',  # hakios stage2 trial-46 vendor_boot.img
        '38eb933ea2768b0cc988f137685768b8719a7e2bcb0166caab3c4e5f48c8cc90',  # hakios stage2 trial-47 vendor_boot.img
        'fbe4c52e22db196b365bf3ee088bf79b5013bbde9294d3980eaffd5795c1d10f',  # hakios stage2 trial-48 vendor_boot.img
        '7918b80b040a4c26a080ddd628ee8623ea9eea2416ad32201d8bfd339cab5bfe',  # hakios stage2 trial-49 vendor_boot.img
        '848e63058bc0baae0e824f0749ca6a4c8c9021c2c929614a06cbe4e3b12d772d',  # hakios stage2 trial-50 vendor_boot.img
        '586a072946adbae4d8ad3b3c091a82712066e77e8ac09b48196766c32e347fda',  # hakios stage2 trial-51 vendor_boot.img
        'dd4771aab5ed007bf9faadb9a8f9136f594553ff49ed27dfaa9e1c2d9e0db83a',  # hakios stage2 trial-52 vendor_boot.img
        'a670dbd264063ca7fd7023d6dfa3a8edae82553d5ef77fb84412ee24eb0df6e5',  # hakios stage2 trial-53 vendor_boot.img
        '9b6dae4a16509273bc7ae846e614de23f46a713a8a7dc99334c6393bbb46b99d',  # hakios stage2 trial-54 vendor_boot.img
        'ddaa6b39e9ef1f12584d9e8e1f0e446e268d55645425d03a38f45d5057bdab1a',  # hakios stage2 trial-55 vendor_boot.img
        '124b1f78064aab348176547f58846e1ed1e3f3c56fef4169e136dd669fd36cbb',  # hakios stage2 trial-56 vendor_boot.img
        '5f1138a85c47fea04a73a2c06706ac1961c8af3d0f4ed0be037e1739d6d04da6',  # hakios stage2 trial-57 vendor_boot.img (Dual-CDC + hotd + offline metallib/crash fixes)
        '42fe8cb2eda655b1a98abf82450e43661b7cc6edae89747ef241d656cb5c7cd8',  # hakios stage2 trial-58 vendor_boot.img (Touch GT9916 + RedwoodGPU sync/keep + m2v 64MiB + Mach-O MTLB slicer + ubc_subr PAC + poster fixes)
        '600bce27ac568740c3eeb3958c7d6f91e5bc52883df3fb7ce484e2f099ffe036',  # hakios stage2 trial-59 vendor_boot.img
        '15d72c5c6a92dcbce1df54506506a519eff2d80b77f13dafce39c6e0db0e0012',  # hakios stage2 trial-60 vendor_boot.img
        '431222226ac650b336304f0ddd87e0252cdcfb4be37613c26896cde5f2441ba4',  # hakios stage2 trial-61 vendor_boot.img
        'ea7496a11f050a1020161fdc0a739d21a8116175aa90f6a92363be3667ebfc4c',  # hakios stage2 trial-62 vendor_boot.img
        '630d7658f65ee69be8cd6c55520a965aea98f26d42b66e7bc5c601a2419abc7e',  # hakios stage2 trial-63 vendor_boot.img
        '5f2730f92fa5bc6fafcd0c4335953b1c71cea3a7e4fc1e07a81bd4914288f7f5',  # hakios stage2 trial-64 vendor_boot.img
        '952fe1e968132ea35f48f957f7c9148855719c37c111729040471cde37ccb864',  # hakios stage2 trial-65-v1 vendor_boot.img
        '29323e40b8b28c6a8d820bb4a86c48c2a6e165e46befc0ab64ec22a250a16524',  # hakios stage2 trial-65 vendor_boot.img
        '21a2c1268d4706957ad76851f1db41da77018e935f68c9e1798eef470af5f868',  # hakios stage2 trial-66 vendor_boot.img
        'c2ddb9b77a26334ae633644bb77085721e056c7b3750aed5f276313aa4dc1c9d',  # hakios stage2 trial-67-v1 vendor_boot.img
        '785bd529d4df0ed72e79ac5778a26ef78c11fa7fc223482c5735bf554f037188',  # hakios stage2 trial-67 vendor_boot.img
        '2b670745cab4b9dfd0a6c721bf2805e9ca05cb0e6bb06b6f07efab1e928adfa5',  # hakios stage2 trial-68 vendor_boot.img
        '74b00e06ca70a3ca1cf8dc17a0207aeb7ccf58372024dadd6c50b753cc6b0b4d',  # hakios stage2 trial-69 vendor_boot.img
        '6c48791f1f8531cf5298360051b1e54afbce42564c92b491afb73e393f625cc7',  # hakios stage2 trial-70 vendor_boot.img
        '1a7c1d2e909cd811ec42f1eb65f2572dd4965640aae8d049b0347c12261d8470',  # hakios stage2 trial-71 vendor_boot.img
        '20ded698f3cfda14a5a5fde149aa35ad35ec1f998003eebc1a0d8eb10ae43bc6',  # hakios stage2 trial-72 vendor_boot.img
        'b5d02bd4c0132d64508fc46d3076c99d5ce0371bc3212549a69142b37e34aef8',  # hakios stage2 trial-73 vendor_boot.img
        '0a113c36adf2dbdaeffee5b21950182ff148a0612b81bedb5e564a738b10dbb2',  # hakios stage2 trial-74 vendor_boot.img
        '9bb4180b01a144cd2ca5bcd519aa6c2d6134c65db9883e009eca7bf4a26a2015',  # hakios stage2 trial-75 vendor_boot.img
        '5a938eacdeb380829e883554769d3b17bc538338b83e709cc7edf7eb6bf73102',  # hakios stage2 trial-76 vendor_boot.img
        '13731312ede240d264331b5c532e379a0eb29c6d04f417d34db00ebb970d1aea',  # hakios stage2 trial-77 vendor_boot.img
        '309cc4c87c6523c30a16a7b2c989ff89f43326ab210f62eb7b59a6d42ab440fc',  # hakios stage2 trial-78 vendor_boot.img
        '4dc941d23509bac1975c2428ea8d4079e9136e1ff83f1b4b7ed5aaa9d6299748',  # hakios stage2 trial-79 vendor_boot.img
        '5b13cc9eb4a3b46f0eb5c029acc9a6b9ce80d12c257a415b3f0e4bc49bf7f575',  # hakios stage2 trial-80 vendor_boot.img
        'd4041d305c5dee407f59ad2aa8a56b8d402349b0e10c9e2c456fb4da53c4ad6e',  # hakios stage2 trial-81 vendor_boot.img
        '0f01dc47261acd04c33e70effb662f3fbd2ca391ae37dcc3cbc14840518c8bbc',  # hakios stage2 trial-82 vendor_boot.img
        '93fa146039eb244ce48ad92a507fbcccb3c6774272e3795844aa4e0a82214f3d',  # hakios stage2 trial-83 vendor_boot.img
        '6f3e548e53e9919999106b51052c52522f868e4e0f1350369125b401209442c8',  # hakios stage2 trial-84 vendor_boot.img
        'a42a8593c9418903a31876b0e9d8045aaf6ba943cae62e0c5f09e66a1eff98b8',  # hakios stage2 trial-85 vendor_boot.img
        '71da61ced870a05ca6985d6e9da93d93b153e5a7daa1eb1dc170ddb7142d2c9e',  # hakios stage2 trial-86 vendor_boot.img
        'd4f0c23a8e22646333496d29c9de258b6015edaa46a5fb1769596122a28b9e49',  # hakios stage2 trial-87 vendor_boot.img
        'f3e983fc1a2fb36c6151a9a026b03f33444af466081ef4f513fe6aaff399c3eb',  # hakios stage2 trial-88 vendor_boot.img
        'c0e9714d42db6d82fcf6a8b75587f6d036acd2a67f1880f603f0c8c0b2d1eefd',  # hakios stage2 trial-89 vendor_boot.img
        '43d3e16ed1826dbc1d99761a8fa717ea5d48e322ab4f364ccd9fa69058f83006',  # hakios stage2 trial-90 vendor_boot.img
        'fdacd4a155ba16b1bf3a42bfec1df9de2834c53e12e1c9a5bf8e304d444a84c2',  # hakios stage2 trial-91 vendor_boot.img
        '5202fc2592a8b1dad37078d9ebbe4421168701db575a102e362aaa10a528f640',  # hakios stage2 trial-92 vendor_boot.img
        '968c386edd4b936ebbc9c1306c4d1cfdb6b81707e01e3e19305464a5254ace5b',  # hakios stage2 trial-93-v1 vendor_boot.img (zh-Hans prefs)
        '74085809677050ef549ce438822a0a83df8515f70f3f617ef10826c8e1b7637b',  # hakios stage2 trial-93 vendor_boot.img (dsu_unixnu=1 + zh-Hans UI + Pinyin)
        '966ee5669f99bd9c8a75182d6da4cbc29b11176d029bb831f82bb24cc5dc9c56',  # hakios stage2 trial-94 vendor_boot.img (MiniAppleARMBacklight dynamic slider)
        'c6263cbbf391048c6fb23b04a14c8d8767699ecf2150dc73c281c1573a41f183',  # hakios stage2 trial-95-v1 vendor_boot.img (PM8550 0x1ee torch)
        '8619a0c4798e8ebf36dd6b2924217684079ff413b985ba5705f61a9ce7214ec9',  # hakios stage2 trial-95 vendor_boot.img (PM8550 0x1ee torch + fixed FigCapturePreloadShaders)
        'b4269a39979059edb044e5829e50f613bd1351e85b55e6a7bfcae4751e5b3865',  # hakios stage2 trial-96-v1 vendor_boot.img (AW86927 linear haptic + AHSFirmwareReadyNotifier)
        'd6d9477b8cc3fba4a9a6430a35745075a79249c2ffe0283bad593e41300ff413',  # hakios stage2 trial-96 vendor_boot.img (AW86927 + AID8021 dual-route + native SpringBoard haptics)
        '68684f7824a7f903ecfc04f8960276007c9a5e3a788860241ff18a8d8b495408',  # hakios stage2 trial-97-probe vendor_boot.img (read-only AW88261 + SMMU probe)
        'f087d46d136c9c8ddd99a58ff409d3eeed16826f8b3c9b14a6c946faa392ce47',  # hakios stage2 trial-97-v1 vendor_boot.img (dual AW88261 + AudioReach)
        'cd11743a1f0a05dbd46b0dddc820e1dab859b6e27c80edb5ad9742a4354c1f5c',  # hakios stage2 trial-97-v2 vendor_boot.img (torch=3 + AUVolume)
        '9f5bc00572042f6e5cdcdedf4b839596c94223cb0680cd041da744420d9aee25',  # hakios stage2 trial-97 vendor_boot.img (dual AW88261 + AudioReach + DisableOutputProcessing + torch=3)
        'd8dbc69b9370e21587ff27182c50be4eb028722161c5fdc1ca9740980d67f8f4',  # hakios stage2 trial-97-sd1 vendor_boot.img (Primary MI2S SD1=2 fix for dual AW88261)
        '2a6e06998a5f32020e74b31bafa0e3bfcf7d60ad89651157e481ae6a5b2a050f',  # hakios stage2 trial-99 audio-clean vendor_boot.img (19.2MHz CoreAudio clock + 40ms prefill + watcher thread)
        '0d85ef7eed8d7a2c85091c687b8baece4c1402ded56d40dcff032863d00e5c52',  # hakios stage2 trial-100-v1 vendor_boot.img (ml_io_map/unmap panic in mpss_probe [5/5])
        '18a5c6d3eb53f6b2df8888ff219e29f1b5959db16429add684c0aa8fbe471663',  # hakios stage2 trial-100-v2 vendor_boot.img (ml_io_map_unmappable fix + 3-way read-only probes + dadaaudio=2)
        'b72622a0b2ac090a15fb4a7a3fec182b5c4f7a18f77b46a98363f352a9566270',  # hakios stage2 trial-101-cam2 vendor_boot.img (Stage 2 common kernel + cam_probe=2)
        '63a2b958c0e6684fcc5ff40f20051b69da01d722f3ed789bc7c6924f4fb0cd87',  # hakios stage2 trial-101-mpss2 vendor_boot.img (Baseband L2-A mpss_probe=2)
        'ebfd53229a8b7253298eccdd9b90f1890766d04df2446e284ce7e3e500b6f850',  # hakios stage2 trial-101-mpss3 vendor_boot.img (Baseband L2-B mpss_probe=3)
        'ce2078106b1f503439e5fdb5d3c4e18cf9e91713139ca932021cd8f165ef69b1',  # hakios stage2 trial-101-mic2 vendor_boot.img (Mic Stage 2 dadamic=2 dadamic_amic=1)
        '82baa93321caed5e76e53b7983f3b6cb6bc47efb2a2be9fdb2b0a7d81a416006',  # hakios stage2 trial-101-mic3 vendor_boot.img (Mic Stage 3 dadamic=3 + DisableInputProcessing)
        '8f0eed556fdf1ebffb1adc56f3ed78cc427de5a0bf9f52c524f79f53044da321',  # hakios stage2 trial-101-mic3-v2 vendor_boot.img (Mic Stage 3 dadamic=3 + 1-ch CLEAN_MIC_DSPG in AID8021)
        'd4afb3a44bc441eefcb971c16ae457649fbeed1a677b47738946ab4309723a34',  # hakios stage2 trial-101-mic3-4ch vendor_boot.img (Mic Stage 3 dadamic=3 + 4-ch OBJECT_CODEC RedwoodAudio + native 4-ch AID8021)
        'c1609a1981836eddb2d684e2600c998fc1f2c6d3a055563df20b9e9896895c8e',  # hakios stage2 trial-101-mic3-3way vendor_boot.img (Mic Stage 3 + 4-ch OBJECT_CODEC + AID8021 + BuiltInMicSelection=1)
        '3b3a1f8ab7988cfb5710772840fd2ad42edf21be0404c270fb827218204781a9',  # hakios stage2 trial-102-cam3 vendor_boot.img (Stage 3 common kernel + cam_probe=3 + 3-way audio baseline)
        'f086c5e53bfeb85f51d8fda4f636ef4c58df2d9279ac83e4f38a11f2f1416787',  # hakios stage2 trial-102-mpss4 vendor_boot.img (Stage 3 common kernel + mpss_probe=4 L3a + 3-way audio baseline)
        '9863f6d292c08ec61b2ec40b17e2ea992d635d6fd5c8c547f0ed79eae8b21413',  # hakios stage2 trial-102-cam3-v2 vendor_boot.img (Stage 3A TPG v2.3.0 + SMMU S2CR fix + 3-way audio baseline)
        'f43cc94ee6728e701ce84614aa3848d1502052bbb4e7912e079e5446809bb037',  # hakios stage2 trial-102-cam3-v2.1 vendor_boot.img (Stage 3A + preserve shared mmcx.lvl for MDSS/DSI display)
        'a21c11483b03ce157ae7a6302b69043e70954e520571ce19eb6dd18ea2e82cc3',  # hakios stage2 trial-103-cam4 vendor_boot.img (Stage 3B-1 OV02F10 1-lane D-PHY + /dev/redwood-camera)
        'c2221bc464fc7fa6c689992237b21affe7cade9d8ae31148d906c6badf138613',  # hakios stage2 trial-104-cam5 vendor_boot.img (Stage 3B-2 OV50E40 3-trio C-PHY + /dev/redwood-camera)
        '9aebd24066bd4cd639f707901deb853aff9ea94773edb5bff661b3d682e0e469',  # hakios stage2 trial-105-cam_live vendor_boot.img (Stage 4 live Camera.app OV50E40 + MiniM2Scaler + V53 Path B1)
        '1965b874787abd0d0fe7535a0afa2c5666a2e0c17412206571855b45cb818751',  # hakios stage2 trial-105-cam_live-v2 vendor_boot.img (Stage 4 v2 FigPulseGenerator/AppleMSG + NativeAdrenoMetalDevice isolation + camera_avtest streaming)
        '692b6492038c77a5040f4bfa076b2be9adc932bad569e875084f0ebf94df1be0',  # hakios stage2 trial-105-cam_live-v3 vendor_boot.img (Stage 4 v3 4-layer RedwoodMetal block + V53 inference strip + cameracaptured.log)
        '18e65ecda02b8cda1b5358ee48403c8ae938b01067b4bfa608cdf816cc2ee5da',  # hakios stage2 trial-105-cam_live-v4 vendor_boot.img (Stage 4 v4 upstream mediamtl=1 + V53 inference strip + FigCapturePreloadShaders skip)
        '0f08d839e1966b9515abdf6132fa14404f9501ee6830fee8f2575dba5212af76',  # hakios stage2 trial-105-cam_live-v5 vendor_boot.img (Stage 4 v5 BWHDRNode/BWGNRNode/BWSISNode dual-guard + HDRSupported=False + AE telemetry)
        'c8a69d2bbadfa9cbbdecc62e9fa7a616bbf4e953fff448e93aa030f948f00c8b',  # hakios stage2 trial-105-cam_live-v6 vendor_boot.img (Stage 4 v6 atomic RUP|AUP + VBI in-place rearm + 100kHz spin I2C zero-freeze)
        '12271a3befa35140b173c4c14bad00669a966f828bec7ee6d2fef0ebc9cab717',  # hakios stage2 trial-105-cam_live-v7 vendor_boot.img (Stage 4 v7 single-enqueue WM0_FIFO==0 invariant + 100kHz spin I2C + VBI recovery)
        'cf865df0d133b8620a120658e0896a24f6b7be2b98472725c6de5fdf3d3f7969',  # hakios stage2 trial-106-cam_live vendor_boot.img (Batch 1+2 120Hz DVFS/DPU sync + V53 Jetsam + xpc-sink + TASK_MAX=1024)
        '9d53cf4541801493276a5c53214c1006d1f4ff647d1c880f68403ea019dc5781',  # hakios stage2 trial-106-cam_live-v2 vendor_boot.img (Batch 1+2 v2 split 31 LaunchAngels + kern.apfs_synthetic mount)
        '420c864a45d5a8a8106a2c3d78f4eba741a26ca1603d30ccea4fd1f84e7cc39e',  # hakios stage2 trial-106-cam_live-v3 vendor_boot.img (Batch 1+2 v3 restore nanoregistryd/nanoregistrylaunchd + 31 LaunchAngels)
        '5a4cf5faae1ec07e620a9c18e318ef459e974ceed5c37e1961ea6df3d5433af3',  # hakios stage2 trial-107-cam_live vendor_boot.img (Batch 3 triple-locked unixnu [6,19.5 GiB) A/B var_store persistence)
        'bb32fef077fb228c24abb569121608277a83ca03b98ec65cb1da42441ca5a1dd',  # hakios stage2 trial-107-cam_live-v2 vendor_boot.img (Batch 3 v2 upstream var_store_acl.inc restore_acl + drop_inherited_acl)
        'dafed369e53427cffe46cb7b496e1f74d1a053784793734c48a9383a4680556e',  # hakios stage2 trial-108-cam_live vendor_boot.img (4-in-1 RO periph probe: RTC/SDAM + BT FAT/GPIO + RM slider/fan)
        'be54733f30ace4f4806005786be0995856559ad1293891866d154cff4183556c',  # hakios stage2 trial-108-cam_live-camfix vendor_boot.img (4-in-1 RO periph probe + RedwoodMetal_t108 IOSurface usecount fix)
        'a419d0065504a3edb941afb26eb4c56c73f71aca19524ba6b14011bd3cb2e200',  # hakios stage2 trial-109-cam_live vendor_boot.img (Step 29A video 8-bit SDR + Step 29B true 0-nit OLED sleep/wake + Step 29C PSCI_SYSTEM_OFF & seld prune)
        '7bae698a24232dd723cc3eb550ef8c476be766732d3a6bda96df7185c0885527',  # hakios stage2 trial-109-cam_live-v2 vendor_boot.img (Step 29C apfs_vfsops vnode_ref/vnode_put shutdown deadlock fix + 29B DCS 0x0A/bl polish)
        'b399d1823b50c9f51a1561b0157a7a42c07aedd337c90f00c2da403e7fa565ad',  # hakios stage2 trial-109-cam_live-v3 vendor_boot.img (Step 29C apfs_vfsops deadlock fix + IOPMrootDomain 2s bounded PM quiesce)
        '4017a033e2a24a28ef13c227cc3fea288d5276efbb4bcd8739e4cae6e9578bd7',  # hakios stage2 trial-110-cam_live vendor_boot.img (iOS 26 BulkAttachments 0x84@0x34 wallpaper alpha fix + MiniIOSurface trapLock/M2Scaler GPU->CPU sync & dc civac)
        '3da4d1dc499d17ea181f5dc6ef673924eb43d8671a740f74d133f25286985415',  # hakios stage2 trial-110-cam_live-v2 vendor_boot.img (+ iOS 26 trap 8 RemoveCoreVideoBridgedValues & trap 9 RemoveBulkAttachments + selector 54 bridged keys)
        '7beae941215716c82428098adc4d0cc0cb55d84bc8100b78ed454d37b724f783',  # hakios stage2 trial-111-cam_live vendor_boot.img (Step 29C-v4 fast shutdown + Step 24 RTC offset + Step 27A/B slider/fan + Step 23 SSC sensors + Step 22 BT Stage 2)
        '50eeba0a70b2e6525224abfc2c6cf233e87ce2f144b66e1c7c920f861b056988',  # hakios stage2 trial-112-cam_live vendor_boot.img (Step 29C-v5 <50ms dark shutdown + ~2s fast off + Step 27A native silent HUD + Step 27B fan 0x46=0x80 + Step 22 BT Stage 3 + Step 23 SSC FastRPC)
        '362f0599622c3b207ac411fd66ec6177e643200d99f00912bc041514dd7ee6d2',  # hakios stage2 trial-113-cam_live vendor_boot.img (Step 31 27/27 Settings + Step 22 BT Stage 3 + Step 23 SSC Sensors ext4 cache + Step 27B Fan eGPIO/invert/9-bit PWM)
        '1b16defe5ff74fe3a27e87ca6b87444ec8b0cac6afee9d05b436684afc143245',  # hakios stage2 trial-114-cam_live vendor_boot.img (Step 28C 49.77MiB metallib migrate + Step 32 /var/jb Procursus/Sileo/SSH/ElleKit + Step 22 BT scan + Step 23 auto-rotate/BL + Step 31B Storage/About)
        'a0678fd1fabc0d12d620850fce293018efc0fc6c916655d31dea9912f732a111',  # hakios stage2 trial-114-v2 vendor_boot.img (jb-t114.patch pure arm64 PAC + BT H4 rx reassembly & 7-dict plist + SpringBoard auto-rotate + Settings Storage/ComputerName fix)
        'bee8e3b8d38c46c82e31ceef8c3ae25a0b22bdea646baf2010bbbfcf24906ddf',  # hakios stage2 trial-114-v3 vendor_boot.img (jb-boot.sh dpkg/status self-heal + Sileo uicache + metal2vulkan iOS rotated fb pitch fix)
        'b4eba8fb0882c891b0db359262d2adbdceabbcdd6e13c51028e708d5b6b740db',  # hakios stage2 trial-115 vendor_boot.img (ControlCenter siriactionsd restore + system-wide libswift_Concurrency 19.2MHz clock patch)
        '2eb68ecf0f106f01cf39ff0dbb92087ab6a041db0d6bb1aaa4319b5a7b934042',  # hakios stage2 trial-116 vendor_boot.img (Swift vm_page_wire + 0ms pandora_sink + poster ATX->PNG + BT 3.2M/bluetoothaudiod + USB-C telemetry/tunnel + GPS S1 + /dev/ufs_var S1 + GPU P6)
        'f732be734d839dcef9094bbb3f35e97fa47c44d0ec500d35985cb69f9dc76c70',  # hakios stage2 trial-117 vendor_boot.img (BT RF NVM .b24 + MiniIOHIDResource + OLED BL zero-drift/ak0991x + builtin HFSX+Journal S2 + Stage 2B locationd/WPS/Compass)
        '2fca5e1e2a772b3b064bee3b72190aee309d9b68303c7b3913c2922008f1d2d6',  # hakios stage2 trial-117-v2 vendor_boot.img (+ HFSX hfs_catalog/hfs_xattr _FORTIFY_SOURCE=2 cross-field & fake-flex fix)
        'fa100e712067c1784e1063ddadde8ab3c7cc771276b95d6332549fb530d6f7e3',  # hakios stage2 trial-117-v3 vendor_boot.img (+ redwood_ufs.c ufs_strategy UPL buf_map/buf_unmap fix)
        '7369a0351a5a6c53d27a71dc2defc45956ce15af0ee465b7b7af4ed43236dd35',  # hakios stage2 trial-118a vendor_boot.img (+ BTAudioHALPlugin.driver A2DP HAL + var_fs=hfs + dadamemlat=1)
        '1d193ccd1698963d784f3b25652db8f24c2122ea3fff2d9ff9238d78d6307d14',  # hakios stage2 trial-118a-v2 vendor_boot.img (+ hfs_journal vnode cap + Track A BTAudioHAL + Track B1 6pt/1.0x EDR + var_fs=hfs + dadamemlat=1)
        '462fc88221a0c66981e29cb787ac8149ba97c7350e29e0795ac02bdf570ca24a',  # hakios stage2 trial-118v3 vendor_boot.img (+ init_t118 /hal bindfs + in_image migration + var_store_t118 native HFSX standby + Track A + Track B1 + var_fs=hfs)
        '117b4db42467134f0277171ccc5f2fd85ce2c04729df2942ac349e5e2e762747',  # hakios stage2 trial-119 vendor_boot.img (14GiB 4-layer UFS write lock + 7.72GiB near-unpruned system + var_fs=hfs)
        '616eaaa4d1e4413746bc4f3ee9c70d6ab9741b166e1a54905de6a08757bb355e',  # hakios stage2 trial-120 vendor_boot.img (GPU G2 3-layer selective RW_HOST flush + RedwoodMetal_t120 + Turnip_t120)
        'fea6ea0db73217b3e3c6e650b3d19d73a5f3a29eb5578f04fdddf9adfe2fb45c',  # hakios stage2 trial-121 vendor_boot.img (RedwoodMetal_t121 bb-surface sync + PR #74 16B IOSurface align + XNU MiniIOSurfaceSetKernelUse & post-scanout fSwapLock)
        'c109afddeefe30b962579bcb0d740f611510f6d20d2332bf992ebd68baca4c28',  # hakios stage2 trial-121 rev2 vendor_boot.img (+ B1-v2 full-screen-only SBSwitcherModifier 6pt corners preserving native Dynamic Island, App Switcher cards & smooth icon->edge morph)
    },
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def validate_sha256_hex(val: str, label: str = 'sha256') -> str:
    clean = (val or '').strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}', clean):
        raise ValueError(f'Invalid {label} (expected 64 lowercase hex chars): {val!r}')
    return clean


def describe_boot_b_sha(digest: str) -> str:
    return KNOWN_BOOT_B_SHA_LABELS.get((digest or '').strip().lower(), 'custom-boot-b')


def assert_allowed_slot_a_target(name: str) -> str:
    if name not in ALLOWED_SLOT_A_PARTITIONS:
        raise RuntimeError(
            f'SAFETY BLOCK: refused non-Slot-A partition write target {name!r} '
            f'(allowed: {sorted(ALLOWED_SLOT_A_PARTITIONS)})'
        )
    return name


def assert_safe_adb_query(query: str, *, has_write_data: bool = False) -> None:
    """Unbypassable hardware safety firewall blocking any write to Slot B, LUN 5 (sdf), or non-allowlisted blocks."""
    q = (query or '').strip()
    ql = q.lower()
    if not q:
        raise RuntimeError('SAFETY BLOCK: empty ADB shell query')

    # Check any dd output target (`of=...`)
    dd_targets = re.findall(r'\bof=([^\s;|&]+)', ql)
    # Check any shell redirection targeting /dev/block
    redir_targets = re.findall(r'>\s*(/dev/block/[^\s;|&]+)', ql)
    all_targets = dd_targets + redir_targets

    if has_write_data and not dd_targets:
        raise RuntimeError(f'SAFETY BLOCK: write data passed without explicit dd of= target: {q!r}')

    for tgt in all_targets:
        for bad in FORBIDDEN_WRITE_TARGETS:
            if bad in tgt:
                raise RuntimeError(
                    f'SAFETY BLOCK: forbidden block write target {tgt!r} (matched {bad!r}) in query: {q!r}'
                )
        if tgt in ('/dev/block/by-name/boot_a', '/dev/block/by-name/vendor_boot_a'):
            continue
        if tgt == '/dev/block/sde':
            # Only permit exact single-sector 4096-byte GPT attribute/CRC update on LUN 4 (sde).
            if not (
                re.search(r'\bbs=1\b', ql)
                and re.search(r'\bcount=4096\b', ql)
                and re.search(r'\bseek=\d+\b', ql)
                and 'conv=notrunc,fsync' in ql
            ):
                raise RuntimeError(
                    f'SAFETY BLOCK: raw LUN 4 (/dev/block/sde) write must be a bounded 4096-byte GPT sector patch: {q!r}'
                )
            continue
        raise RuntimeError(f'SAFETY BLOCK: block write target {tgt!r} is outside Slot-A/LUN-4-GPT allowlist: {q!r}')

    # Guard against accidental wipe outside tmpfs staging dir
    if re.search(r'\brm\s+-[rf]*\s+/(?!dev/nxlog-sol3(?:/|\b))', ql):
        raise RuntimeError(f'SAFETY BLOCK: refused rm outside /dev/nxlog-sol3: {q!r}')


def assert_safe_fastboot_argv(argv: list[str]) -> None:
    """Unbypassable fastboot safety firewall blocking Slot B / LUN 5 flashes or slot-b mutations."""
    low = [str(a).strip().lower() for a in argv]
    joined = ' '.join(low)
    for bad in ('boot_b', 'vendor_boot_b', 'modemst1', 'modemst2', 'fsg', 'fsc', 'ztecfg', 'sdf'):
        if bad in joined and any(op in low for op in ('flash', 'erase', 'format', 'flash:raw')):
            raise RuntimeError(f'SAFETY BLOCK: forbidden fastboot mutation touching {bad!r}: {argv!r}')
    for idx, tok in enumerate(low):
        if tok in ('flash', 'erase', 'format') and idx + 1 < len(low):
            part = low[idx + 1]
            if part not in ALLOWED_SLOT_A_PARTITIONS:
                raise RuntimeError(
                    f'SAFETY BLOCK: fastboot {tok} target {part!r} outside Slot-A allowlist: {argv!r}'
                )


def is_transient_adb_error(stderr_bytes: bytes, returncode: int) -> bool:
    if returncode == 0:
        return False
    low = (stderr_bytes or b'').decode('utf-8', errors='replace').lower()
    if 'more than one' in low or 'permission denied' in low:
        return False
    if any(m in low for m in TRANSIENT_ADB_ERROR_MARKERS):
        return True
    if RE_ADB_SERIAL_NOT_FOUND.search(low):
        return True
    # Windows adb.exe returns -1 (4294967295) / 255 on abrupt USB/adbd drop with empty or short transport stderr.
    if returncode in (-1, 255, 4294967295) and (
        not low.strip()
        or any(tok in low for tok in ('not found', 'offline', 'closed', 'reset', 'fault', 'transport', 'inaccessible'))
    ):
        return True
    return False


def validate_nonempty_output(raw: bytes) -> bool:
    return bool(raw and raw.strip())


def validate_decimal_int_output(raw: bytes) -> bool:
    s = (raw or b'').decode('utf-8', errors='replace').strip()
    return bool(s and s.isdigit() and int(s) > 0)


def validate_exact_bytes_output(expected_len: int):
    def _check(raw: bytes) -> bool:
        return isinstance(raw, (bytes, bytearray)) and len(raw) == expected_len
    return _check


def validate_service_parcel_output(raw: bytes) -> bool:
    return bool(raw and b'Result: Parcel(' in raw and b')' in raw)


def validate_single_sha256_output(raw: bytes) -> bool:
    parts = (raw or b'').decode('utf-8', errors='replace').strip().split()
    return bool(parts and re.fullmatch(r'[0-9a-fA-F]{64}', parts[0]))


def parse_sha256_lines(raw: bytes, expected_names: tuple[str, ...]) -> dict[str, str] | None:
    """Parse sha256sum output; return {basename: sha256} only if ALL expected_names have valid 64-hex digests."""
    seen: dict[str, str] = {}
    for line in (raw or b'').decode('utf-8', errors='replace').splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        digest, path = parts[0].lower(), parts[1]
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            continue
        pname = path.rsplit('/', 1)[-1]
        seen[pname] = digest
    if all(name in seen for name in expected_names):
        return seen
    return None


def settle_adb_transport(
    serial: str,
    *,
    run_fn=subprocess.run,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
    wait_timeout_s: float = 15.0,
    post_write_delay_s: float = 0.0,
) -> bool:
    """Wait for ADB USB transport and Magisk su exec-out channel to settle after heavy 100 MiB writes or hiccups."""
    assert_safe_adb_query(ADB_READY_QUERY, has_write_data=False)
    if post_write_delay_s > 0.0:
        sleep_fn(float(post_write_delay_s))
    deadline = monotonic_fn() + max(0.5, float(wait_timeout_s))
    try:
        rem = max(1.0, deadline - monotonic_fn())
        run_fn(['adb', '-s', serial, 'wait-for-device'], capture_output=True, timeout=min(10.0, rem))
    except (subprocess.SubprocessError, OSError):
        pass
    while True:
        try:
            rem = max(1.0, deadline - monotonic_fn())
            res = run_fn(
                ['adb', '-s', serial, 'exec-out', 'su -c ' + shlex.quote(ADB_READY_QUERY)],
                capture_output=True,
                timeout=min(5.0, rem),
            )
            if res.returncode == 0 and b'ADB_READY' in (res.stdout or b''):
                return True
        except (subprocess.SubprocessError, OSError):
            pass
        rem = deadline - monotonic_fn()
        if rem <= 0.0:
            return False
        sleep_fn(min(0.5, rem))


def run_adb_command_with_retry(
    cmd: list[str],
    label: str,
    *,
    out_dir: Path | None,
    report: dict,
    save_fn,
    timeout: int = 60,
    required: bool = True,
    data: bytes | None = None,
    max_attempts: int = 1,
    output_validator=None,
    settle_fn=None,
    run_fn=subprocess.run,
    sleep_fn=time.sleep,
):
    """Execute ADB command with bounded retries for transient transport drops AND rc=0 empty/truncated exec-out output."""
    last_rc = 0
    last_reason = ''
    last_stdout_len = 0
    attempts = max(1, int(max_attempts))
    for attempt in range(1, attempts + 1):
        item: dict = {'label': label, 'command': cmd, 'state': 'started', 'attempt': attempt}
        if data is not None:
            item.update(stdin_bytes=len(data), stdin_sha256=sha(data))
        report['commands'].append(item)
        save_fn()
        try:
            result = run_fn(cmd, input=data, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            if out_dir is not None:
                (out_dir / f'{label}.out').write_bytes(error.stdout or b'')
                (out_dir / f'{label}.err').write_bytes(error.stderr or b'')
            item['state'] = 'timeout'
            last_reason = 'timeout'
            save_fn()
            if attempt < attempts:
                item['transient_retry'] = True
                item['retry_reason'] = 'timeout'
                save_fn()
                if settle_fn is not None:
                    settle_fn()
                sleep_fn(min(0.75 * attempt, 3.0))
                continue
            if required:
                raise RuntimeError(f'{label}: timeout') from error
            return None
        if out_dir is not None:
            (out_dir / f'{label}.out').write_bytes(result.stdout)
            (out_dir / f'{label}.err').write_bytes(result.stderr)
            if attempt < attempts and result.stderr:
                (out_dir / f'{label}.attempt{attempt}.err').write_bytes(result.stderr)
        item.update(state='exited', exit_status=result.returncode)
        save_fn()
        last_rc = result.returncode
        last_stdout_len = len(result.stdout)
        if result.returncode == 0:
            if output_validator is None or output_validator(result.stdout):
                return result.stdout
            last_reason = 'empty_or_truncated_output'
            item['stdout_bytes'] = last_stdout_len
            if attempt < attempts:
                item['transient_retry'] = True
                item['retry_reason'] = 'empty_or_truncated_output'
                save_fn()
                if settle_fn is not None:
                    settle_fn()
                sleep_fn(min(0.5 * attempt, 2.0))
                continue
            item['retry_reason'] = 'empty_or_truncated_output_exhausted'
            save_fn()
            break
        if attempt < attempts and is_transient_adb_error(result.stderr, result.returncode):
            last_reason = 'transient_adb_error'
            item['transient_retry'] = True
            item['retry_reason'] = 'transient_adb_error'
            save_fn()
            if settle_fn is not None:
                settle_fn()
            sleep_fn(min(0.75 * attempt, 3.0))
            continue
        break
    if required:
        if last_rc == 0 and last_reason == 'empty_or_truncated_output':
            raise RuntimeError(
                f'{label}: ADB returned rc=0 with empty/truncated output ({last_stdout_len} B) after {attempts} attempts'
            )
        raise RuntimeError(f'{label}: ADB exit {last_rc}')
    return None


def verify_single_trial_gpt_readback(
    before_raw: bytes,
    after_raw: bytes,
    first_lba: int,
    header_lba: int,
) -> dict[str, int | str | bool]:
    """Verify readback LUN 4 GPT has boot_a retry==1, boot_b SUCCESSFUL intact, and all non-boot_a entries unchanged."""
    _, _, _, _, before_entries = validate(before_raw, first_lba, header_lba)
    _, _, _, _, after_entries = validate(after_raw, first_lba, header_lba)
    assert set(before_entries.keys()) == set(after_entries.keys()), 'GPT partition set changed unexpectedly'

    a_attr = after_entries['boot_a']['attributes']
    a_retries = (a_attr >> 51) & 7
    assert a_retries == 1, f'boot_a readback retry count expected 1, got {a_retries} (attrs={hex(a_attr)})'
    assert (a_attr & (1 << 50)) != 0, f'boot_a readback missing ACTIVE bit (attrs={hex(a_attr)})'
    assert (a_attr & ((1 << 54) | (1 << 55))) == 0, f'boot_a readback has unexpected SUCCESSFUL/UNBOOTABLE bit (attrs={hex(a_attr)})'

    b_attr = after_entries['boot_b']['attributes']
    assert (b_attr & (1 << 54)) != 0 and (b_attr & (1 << 55)) == 0, (
        f'boot_b readback lost SUCCESSFUL or gained UNBOOTABLE bit (attrs={hex(b_attr)})'
    )
    for pname, prev in before_entries.items():
        cur = after_entries[pname]
        assert cur['start'] == prev['start'] and cur['end'] == prev['end'] and cur['type_guid'] == prev['type_guid'], (
            f'Partition geometry/type changed for {pname}'
        )
        if pname != 'boot_a':
            assert cur == prev, f'Non-boot_a GPT entry mutated: {pname}'
    return {
        'boot_a_retries': a_retries,
        'boot_a_attributes': hex(a_attr),
        'boot_b_attributes': hex(b_attr),
        'boot_b_intact': True,
    }


def resolve_serial(explicit: str | None, *, retries: int = 3, retry_delay_s: float = 1.0) -> str:
    if explicit:
        return explicit
    env_serial = os.environ.get('ADB_SERIAL', '').strip()
    if env_serial:
        return env_serial
    attempts = max(1, int(retries) + 1)
    last_err: Exception | None = None
    for attempt in range(attempts):
        try:
            out = subprocess.check_output(['adb', 'devices'], text=True, timeout=30)
            devs = [
                line.strip().split()[0]
                for line in out.splitlines()[1:]
                if len(line.strip().split()) >= 2 and line.strip().split()[1] == 'device'
            ]
            if len(devs) == 1:
                return devs[0]
            if len(devs) > 1:
                raise RuntimeError(f'Multiple ADB devices connected ({devs}); pass --serial <SERIAL> or set ADB_SERIAL.')
            last_err = RuntimeError('No authorized ADB device detected. Connect NX789J in Android _b.')
        except (subprocess.SubprocessError, OSError) as exc:
            last_err = exc
        if attempt + 1 < attempts:
            time.sleep(retry_delay_s)
    assert last_err is not None
    raise last_err


def probe_adb_boot_id(serial: str, *, timeout: float = 5.0) -> str | None:
    """Return current Android boot_id if ADB device is still online, or None once disconnected."""
    try:
        res = subprocess.run(
            ['adb', '-s', serial, 'shell', 'cat', '/proc/sys/kernel/random/boot_id'],
            capture_output=True,
            timeout=timeout,
        )
    except (subprocess.SubprocessError, OSError):
        return None
    if res.returncode != 0:
        return None
    val = res.stdout.decode('utf-8', errors='replace').strip()
    return val or None


def wait_for_adb_disconnect(
    probe_fn,
    *,
    boot_before: str | None = None,
    timeout_s: float = DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S,
    poll_interval_s: float = 1.0,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
) -> tuple[bool, str, int]:
    """Poll probe_fn up to timeout_s until ADB disconnects or boot_id changes."""
    deadline = monotonic_fn() + max(0.0, float(timeout_s))
    polls = 0
    while True:
        polls += 1
        cur = probe_fn()
        if not cur:
            return True, 'adb_disconnected', polls
        if boot_before and cur != boot_before:
            return True, 'boot_id_changed', polls
        rem = deadline - monotonic_fn()
        if rem <= 0.0:
            return False, 'still_online_same_boot_id', polls
        sleep_fn(min(max(0.05, float(poll_interval_s)), rem))


def issue_verified_reboot(
    command_fn,
    root_fn,
    *,
    boot_before: str | None,
    probe_fn,
    last_cmd_getter=None,
    err_bytes_getter=None,
    disconnect_timeout_s: float = DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S,
    fallback_timeout_s: float = DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S,
    poll_interval_s: float = 1.0,
    sleep_fn=time.sleep,
    monotonic_fn=time.monotonic,
) -> dict[str, object]:
    """Issue `adb reboot`, verify ADB disconnect within 15s, and auto-fallback to `su -c "sync; svc power reboot || reboot"`."""
    reb_out = command_fn('reboot-to-xnu-trial', ['reboot'], timeout=20, required=False, retry_transient=False)
    if reb_out is None and last_cmd_getter is not None:
        reb_item = last_cmd_getter()
        reb_err = err_bytes_getter('reboot-to-xnu-trial') if err_bytes_getter is not None else b''
        if reb_item.get('state') != 'timeout' and not is_transient_adb_error(reb_err, int(reb_item.get('exit_status', 1))):
            raise RuntimeError(
                f'reboot-to-xnu-trial failed: rc={reb_item.get("exit_status")} '
                f'err={reb_err.decode(errors="replace").strip()}'
            )

    if disconnect_timeout_s <= 0.0:
        return {
            'method': 'adb_reboot',
            'disconnected': reb_out is None,
            'fallback_used': False,
            'reason': 'disconnect_wait_skipped',
            'primary_polls': 0,
            'fallback_polls': 0,
        }

    ok, reason, polls = wait_for_adb_disconnect(
        probe_fn,
        boot_before=boot_before,
        timeout_s=disconnect_timeout_s,
        poll_interval_s=poll_interval_s,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )
    if ok:
        return {
            'method': 'adb_reboot',
            'disconnected': True,
            'fallback_used': False,
            'reason': reason,
            'primary_polls': polls,
            'fallback_polls': 0,
        }

    print(
        f'WARNING: adb reboot did not disconnect device within {disconnect_timeout_s:.1f}s '
        f'(boot_id unchanged); falling back to su -c "{REBOOT_FALLBACK_QUERY}"',
        file=sys.stderr,
        flush=True,
    )
    assert_safe_adb_query(REBOOT_FALLBACK_QUERY, has_write_data=False)
    root_fn(
        'reboot-to-xnu-trial-su-fallback',
        REBOOT_FALLBACK_QUERY,
        timeout=20,
        required=False,
        retry_transient=False,
    )
    fb_ok, fb_reason, fb_polls = wait_for_adb_disconnect(
        probe_fn,
        boot_before=boot_before,
        timeout_s=fallback_timeout_s,
        poll_interval_s=poll_interval_s,
        sleep_fn=sleep_fn,
        monotonic_fn=monotonic_fn,
    )
    if fb_ok:
        return {
            'method': 'su_svc_power_reboot_fallback',
            'disconnected': True,
            'fallback_used': True,
            'reason': fb_reason,
            'primary_polls': polls,
            'fallback_polls': fb_polls,
        }
    raise RuntimeError(
        f'REBOOT FAILED: device remained online with unchanged boot_id ({boot_before or "unknown"}) '
        f'after adb reboot ({disconnect_timeout_s:.1f}s) and su fallback ({fallback_timeout_s:.1f}s); '
        'Slot A retry=1 was NOT consumed'
    )


def load_expected_b(backup_dir: Path) -> dict[str, str]:
    manifest = backup_dir / 'sha256sums.json'
    if manifest.is_file():
        data = json.loads(manifest.read_text(encoding='utf-8'))
        parts = data.get('partitions', {})
        if 'boot_b' in parts and 'vendor_boot_b' in parts:
            return {'boot_b': parts['boot_b']['sha256'].lower(), 'vendor_boot_b': parts['vendor_boot_b']['sha256'].lower()}
    if (backup_dir / 'boot_b.img').is_file() and (backup_dir / 'vendor_boot_b.img').is_file():
        return {
            'boot_b': sha_file(backup_dir / 'boot_b.img'),
            'vendor_boot_b': sha_file(backup_dir / 'vendor_boot_b.img'),
        }
    return dict(EXPECTED_B)


def load_allowed_prior_a(backup_dir: Path, images_dir: Path) -> dict[str, set[str]]:
    allowed = {k: set(v) for k, v in ALLOWED_PRIOR_A.items()}
    manifest = backup_dir / 'sha256sums.json'
    if manifest.is_file():
        parts = json.loads(manifest.read_text(encoding='utf-8')).get('partitions', {})
        for name in ('boot_a', 'vendor_boot_a'):
            if name in parts and 'sha256' in parts[name]:
                allowed[name].add(parts[name]['sha256'].lower())
    for name in ('boot_a', 'vendor_boot_a'):
        p = backup_dir / f'{name}.img'
        if p.is_file():
            allowed[name].add(sha_file(p))
    for part_name, img_name in (('boot_a', 'boot.img'), ('vendor_boot_a', 'vendor_boot.img')):
        p = images_dir / img_name
        if p.is_file() and p.stat().st_size == 96 * 1024 * 1024:
            allowed[part_name].add(sha_file(p))
    return allowed


def extract_nxlog_id(kernel_args: str) -> str:
    m = re.search(r'(?:^|\s)nxlog-id=(\S+)', kernel_args)
    if not m:
        raise ValueError(f'Missing nxlog-id in kernel_args: {kernel_args}')
    return m.group(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trial-dir', type=Path, required=True)
    parser.add_argument('--backup-dir', type=Path, default=DEFAULT_BACKUP)
    parser.add_argument('--serial', default=None, help='ADB device serial (default: auto-detect single device)')
    parser.add_argument('--collect-only', action='store_true')
    parser.add_argument('--run-dir', type=Path)
    parser.add_argument('--restore-a', action='store_true')
    parser.add_argument('--allow-any-prior-a', action='store_true',
                        help='Skip prior boot_a/vendor_boot_a allowlist check (Slot B & GPT guards still enforced)')
    parser.add_argument('--boot-b-sha', default=None,
                        help='Expected SHA-256 for boot_b when DualBoot is installed on boot_b (vendor_boot_b still strictly matches stock backup)')
    parser.add_argument('--adb-retries', type=int, default=DEFAULT_ADB_RETRIES,
                        help=f'Bounded retries for transient ADB drops & empty exec-out output (0..{MAX_ADB_RETRIES}, default: {DEFAULT_ADB_RETRIES})')
    parser.add_argument('--post-write-settle', type=float, default=DEFAULT_POST_WRITE_SETTLE_S,
                        help=f'Seconds to settle USB/ADB after 96 MiB image write before readback (0..10, default: {DEFAULT_POST_WRITE_SETTLE_S})')
    parser.add_argument('--reboot-disconnect-timeout', type=float, default=DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S,
                        help='Seconds to wait for ADB disconnect after adb reboot before su reboot fallback (0..60, default: 15.0)')
    parser.add_argument('--dry-run', action='store_true',
                        help='100% offline pre-flight check of trial-dir images, SHA-256, payload.json & Slot-B guards (ZERO ADB/device access)')
    args = parser.parse_args()
    if args.adb_retries < 0 or args.adb_retries > MAX_ADB_RETRIES:
        parser.error(f'--adb-retries must be in [0, {MAX_ADB_RETRIES}], got {args.adb_retries}')
    if args.post_write_settle < 0.0 or args.post_write_settle > 10.0:
        parser.error(f'--post-write-settle must be in [0, 10], got {args.post_write_settle}')
    if args.reboot_disconnect_timeout < 0.0 or args.reboot_disconnect_timeout > 60.0:
        parser.error(f'--reboot-disconnect-timeout must be in [0, 60], got {args.reboot_disconnect_timeout}')

    images = args.trial_dir.resolve()
    backup_dir = args.backup_dir.resolve()
    expected_b = load_expected_b(backup_dir)
    boot_b_source = 'backup_manifest_or_default'
    if args.boot_b_sha:
        expected_b['boot_b'] = validate_sha256_hex(args.boot_b_sha, '--boot-b-sha')
        boot_b_source = 'cli_explicit_boot_b_sha'
    expected_b['boot_b'] = validate_sha256_hex(expected_b['boot_b'], 'expected boot_b SHA-256')
    expected_b['vendor_boot_b'] = validate_sha256_hex(expected_b['vendor_boot_b'], 'expected vendor_boot_b SHA-256')
    if expected_b['boot_b'] == RETIRED_STALE_BOOT_B_SHA:
        print(
            f'WARNING: expected boot_b SHA-256 is retired legacy t134v4 hash ({RETIRED_STALE_BOOT_B_SHA[:12]}...); '
            f'verified DualBoot v9 Slot B is {VERIFIED_DUALBOOT_V9_BOOT_B_SHA[:12]}...',
            file=sys.stderr,
            flush=True,
        )
    allowed_prior_a = load_allowed_prior_a(backup_dir, images)
    payload_meta = json.loads((images / 'payload.json').read_text(encoding='utf-8'))
    kernel_args = payload_meta['kernel_args']
    expected_log_id = extract_nxlog_id(kernel_args)

    if args.dry_run:
        expected_sz = SLOT_A_PARTITION_BYTES
        boot_img = images / 'boot.img'
        vboot_img = images / 'vendor_boot.img'
        assert boot_img.is_file() and boot_img.stat().st_size == expected_sz, f'Invalid boot.img: {boot_img}'
        assert vboot_img.is_file() and vboot_img.stat().st_size == expected_sz, f'Invalid vendor_boot.img: {vboot_img}'
        boot_sha = sha_file(boot_img)
        vboot_sha = sha_file(vboot_img)
        assert len(kernel_args) <= 927, f'kernel_args too long ({len(kernel_args)} > 927 B)'
        vsha_file = images / 'vendor_boot.img.sha256'
        if vsha_file.is_file():
            rec = vsha_file.read_text(encoding='utf-8').strip().split()[0].lower()
            assert rec == vboot_sha, f'vendor_boot.img.sha256 mismatch: {rec} != {vboot_sha}'
        manifest_file = images / 'manifest.json'
        if manifest_file.is_file():
            mf = json.loads(manifest_file.read_text(encoding='utf-8'))
            if 'vboot_sha' in mf:
                assert mf['vboot_sha'].lower() == vboot_sha, f'manifest vboot_sha mismatch: {mf["vboot_sha"]} != {vboot_sha}'
            if 'boot_img_sha' in mf:
                assert mf['boot_img_sha'].lower() == boot_sha, f'manifest boot_img_sha mismatch: {mf["boot_img_sha"]} != {boot_sha}'
        print(f'[DRY-RUN PASS] trial_dir={images}')
        print(f'  boot.img          : {boot_img.stat().st_size} B  sha256={boot_sha}')
        print(f'  vendor_boot.img   : {vboot_img.stat().st_size} B  sha256={vboot_sha}')
        print(f'  expected boot_b   : {expected_b["boot_b"]} ({describe_boot_b_sha(expected_b["boot_b"])}, source={boot_b_source})')
        print(f'  expected vboot_b  : {expected_b["vendor_boot_b"]}')
        print(f'  nxlog-id / cmdline: {expected_log_id} ({len(kernel_args)} B <= 927 B)')
        print(f'  allowed prior A   : boot_a={len(allowed_prior_a["boot_a"])}, vendor_boot_a={len(allowed_prior_a["vendor_boot_a"])}')
        print('  ZERO ADB / device / Slot B / LUN 5 touches.')
        return 0

    serial = resolve_serial(args.serial, retries=args.adb_retries)

    out = args.run_dir.resolve() if args.run_dir else (images / ('run-' + datetime.now().strftime('%Y%m%d-%H%M%S')))
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / 'deployment.json'
    if report_path.is_file():
        report = json.loads(report_path.read_text())
    else:
        report = {
            'expected_id': expected_log_id,
            'trial_dir': str(images),
            'serial': serial,
            'commands': [],
            'image_write_allowlist': ['boot_a', 'vendor_boot_a'],
            'metadata_changes': ['Android boot-control select A', 'boot_a retries set to one with GPT CRCs'],
            'userdata_writes': False,
            'b_image_writes': False,
            'reboot_requested': False,
            'hardware_success': False,
        }

    def save() -> None:
        report_path.write_text(json.dumps(report, indent=2) + '\n')

    def command(
        label: str,
        tail: list[str],
        *,
        timeout: int = 60,
        required: bool = True,
        data: bytes | None = None,
        retry_transient: bool = True,
        output_validator=None,
    ):
        cmd = ['adb', '-s', serial, *tail]
        max_attempts = (args.adb_retries + 1) if retry_transient else 1
        return run_adb_command_with_retry(
            cmd,
            label,
            out_dir=out,
            report=report,
            save_fn=save,
            timeout=timeout,
            required=required,
            data=data,
            max_attempts=max_attempts,
            output_validator=output_validator,
            settle_fn=(lambda: settle_adb_transport(serial, wait_timeout_s=15.0)) if retry_transient else None,
        )

    def root(label: str, query: str, **kwargs):
        data = kwargs.pop('data', None)
        assert_safe_adb_query(query, has_write_data=(data is not None))
        remote = None
        if data is not None:
            assert query.startswith('dd ') and ' if=' not in query
            local = out / f'{label}.stdin.bin'
            local.write_bytes(data)
            remote = f'/dev/nxlog-sol3/{label}.bin'
            try:
                command(f'{label}-push-tmpfs', ['push', str(local), remote], timeout=300, retry_transient=True)
                checksum = command(
                    f'{label}-tmpfs-sha',
                    ['exec-out', 'su -c ' + shlex.quote(f'sha256sum {remote}')],
                    retry_transient=True,
                    output_validator=validate_single_sha256_output,
                )
                assert checksum.split()[0].decode().lower() == sha(data), f'{label}: staged transfer SHA mismatch'
                write_query = query.replace('dd ', f'dd if={remote} ', 1)
                assert_safe_adb_query(write_query, has_write_data=True)
                return command(label, ['exec-out', 'su -c ' + shlex.quote(write_query)], **kwargs)
            finally:
                command(
                    f'{label}-remove-tmpfs',
                    ['exec-out', 'su -c ' + shlex.quote(f'rm -f {remote}')],
                    required=False,
                    retry_transient=False,
                )
        return command(label, ['exec-out', 'su -c ' + shlex.quote(query)], **kwargs)

    def verify_slot_b_hashes(label: str) -> None:
        raw_b = root(
            label,
            'sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b',
            timeout=120,
            output_validator=lambda b: parse_sha256_lines(b, ('boot_b', 'vendor_boot_b')) is not None,
        )
        seen = parse_sha256_lines(raw_b, ('boot_b', 'vendor_boot_b'))
        if seen is None:
            raise RuntimeError(f'{label}: missing SHA-256 line for boot_b or vendor_boot_b')
        for pname in ('boot_b', 'vendor_boot_b'):
            if expected_b[pname] != seen[pname]:
                raise RuntimeError(
                    f'SAFETY BLOCK ({label}): {pname} SHA-256 mismatch! '
                    f'actual={seen[pname]} ({describe_boot_b_sha(seen[pname])}) != '
                    f'expected={expected_b[pname]} ({describe_boot_b_sha(expected_b[pname])}, source={boot_b_source})'
                )

    def primary_and_backup(label: str, block: str):
        size = int(root(
            f'{label}-size',
            f'blockdev --getsize64 /dev/block/{block}',
            output_validator=validate_decimal_int_output,
        ))
        sectors = size // SECTOR
        primary = root(
            f'{label}-primary',
            f'dd if=/dev/block/{block} bs=4096 count=34 status=none',
            output_validator=validate_exact_bytes_output(GPT_READ_BYTES),
        )
        backup = root(
            f'{label}-backup',
            f'dd if=/dev/block/{block} bs=4096 skip={sectors - 34} count=34 status=none',
            output_validator=validate_exact_bytes_output(GPT_READ_BYTES),
        )
        hp, _, _, _, pe = validate(primary, 0, 1)
        hb, _, _, _, be = validate(backup, sectors - 34, sectors - 1)
        assert hp[9] == hb[9] and hp[13] == hb[13] and pe.keys() == be.keys()
        return primary, backup, sectors

    def write_image(name: str, path: Path, label: str) -> None:
        assert_allowed_slot_a_target(name)
        data = path.read_bytes()
        if not (0 < len(data) <= SLOT_A_PARTITION_BYTES):
            raise ValueError(f'SAFETY BLOCK: {name} image size {len(data)} B outside (0, {SLOT_A_PARTITION_BYTES}]')
        if len(data) == SLOT_A_PARTITION_BYTES:
            expected = data
        else:
            original = (backup_dir / f'{name}.img').read_bytes()
            expected = data + original[len(data):]
        current = root(
            f'{label}-precheck',
            f'sha256sum /dev/block/by-name/{name}',
            timeout=120,
            output_validator=validate_single_sha256_output,
        ).split()[0].decode().lower()
        if current == sha(expected):
            print(f'SKIP_IDENTICAL_A_IMAGE {name} sha256={current}', flush=True)
            report.setdefault('image_readbacks', []).append({
                'label': label, 'partition': name, 'bytes': len(expected), 'sha256': current, 'skipped_identical': True
            })
            save()
            return
        print(f'WRITING_A_IMAGE {name} ({len(data)} bytes)', flush=True)
        root(f'{label}-write', f'dd of=/dev/block/by-name/{name} bs=1048576 conv=notrunc,fsync status=none',
             timeout=120, data=data)
        settled = settle_adb_transport(serial, wait_timeout_s=15.0, post_write_delay_s=args.post_write_settle)
        report.setdefault('post_write_settles', []).append({'label': label, 'partition': name, 'settled': settled})
        save()
        actual_sha = root(
            f'{label}-readback-sha',
            f'sha256sum /dev/block/by-name/{name}',
            timeout=120,
            output_validator=validate_single_sha256_output,
        ).split()[0].decode().lower()
        assert actual_sha == sha(expected), f'{name} readback SHA mismatch: {actual_sha} != {sha(expected)}'
        report.setdefault('image_readbacks', []).append({
            'label': label, 'partition': name, 'bytes': len(expected), 'sha256': actual_sha
        })
        save()
        print(f'A_FULL_READBACK_VERIFIED {name} {actual_sha}', flush=True)

    if args.collect_only:
        assert command('collect-slot', ['shell', 'getprop', 'ro.boot.slot_suffix'], output_validator=validate_nonempty_output).strip() == b'_b'
        assert command('collect-complete', ['shell', 'getprop', 'sys.boot_completed'], output_validator=validate_nonempty_output).strip() == b'1'
        root('collect-tmpfs-create', 'rm -rf /dev/nxlog-sol3 && mkdir -m 0777 /dev/nxlog-sol3')

        pstore_dir = out / 'pstore-raw'
        pstore_dir.mkdir(exist_ok=True)
        pstore_files = root('pstore-ls', 'ls /sys/fs/pstore 2>/dev/null || true', required=False) or b''
        for fn in pstore_files.decode(errors='replace').split():
            fn = fn.strip()
            if not fn:
                continue
            blob = root(f'pstore-read-{fn}', f'cat /sys/fs/pstore/{shlex.quote(fn)}', required=False)
            if blob is not None:
                (pstore_dir / fn).write_bytes(blob)

        verify_slot_b_hashes('after-b-hashes')
        report['b_images_full_sha256_unchanged'] = True
        root('select-b-after-trial', f'service call {SERVICE} 9 i32 1', output_validator=validate_service_parcel_output)
        root('mark-b-successful-after', f'service call {SERVICE} 8', output_validator=validate_service_parcel_output)
        assert b'00000000 00000001' in root('active-slot-final-b', f'service call {SERVICE} 1', output_validator=validate_service_parcel_output)
        assert b'00000000 00000001' in root('b-successful-final', f'service call {SERVICE} 7 i32 1', output_validator=validate_service_parcel_output)
        if args.restore_a:
            for name in ('vendor_boot_a', 'boot_a'):
                write_image(name, backup_dir / f'{name}.img', f'restore-{name}')
            report['a_images_restored_to_original_full_bytes'] = True
        root('tmpfs-stage-remove', 'rm -rf /dev/nxlog-sol3', required=False)
        save()
        print(f'COLLECT_DONE hardware_success={report["hardware_success"]} exit=0 out={out}', flush=True)
        return 0

    assert command('model', ['shell', 'getprop', 'ro.product.model'], output_validator=validate_nonempty_output).strip() == b'NX789J'
    assert command('slot-before', ['shell', 'getprop', 'ro.boot.slot_suffix'], output_validator=validate_nonempty_output).strip() == b'_b'
    assert command('complete-before', ['shell', 'getprop', 'sys.boot_completed'], output_validator=validate_nonempty_output).strip() == b'1'
    boot_before = command('boot-before', ['shell', 'cat', '/proc/sys/kernel/random/boot_id'], output_validator=validate_nonempty_output).strip().decode()
    report['boot_before'] = boot_before

    assert root('tmpfs-check', 'stat -f -c %T /dev', output_validator=validate_nonempty_output).strip() == b'tmpfs'
    root('tmpfs-stage-create', 'rm -rf /dev/nxlog-sol3 && mkdir -m 0777 /dev/nxlog-sol3')
    assert b'00000000 00000000' in root('merge-status', f'service call {SERVICE} 4', output_validator=validate_service_parcel_output)
    if b'00000000 00000001' not in root('b-successful-before', f'service call {SERVICE} 7 i32 1', output_validator=validate_service_parcel_output):
        root('mark-b-successful-before', f'service call {SERVICE} 8', output_validator=validate_service_parcel_output)
    assert b'00000000 00000001' in root('b-successful-confirm', f'service call {SERVICE} 7 i32 1', output_validator=validate_service_parcel_output)

    verify_slot_b_hashes('before-b-hashes')

    before_gpts = {}
    for lun, block in enumerate(('sda', 'sdb', 'sdc', 'sdd', 'sde', 'sdf')):
        before_gpts[lun] = primary_and_backup(f'lun{lun}-before', block)

    for name in ('boot_a', 'vendor_boot_a'):
        actual_sha = root(
            f'{name}-prior-check',
            f'sha256sum /dev/block/by-name/{name}',
            timeout=120,
            output_validator=validate_single_sha256_output,
        ).split()[0].decode().lower()
        if not args.allow_any_prior_a:
            assert actual_sha in allowed_prior_a[name], (
                f'{name} unexpected prior sha256: {actual_sha} '
                '(ensure --backup-dir contains your stock Slot A backup, or pass --allow-any-prior-a)'
            )

    write_image('boot_a', images / 'boot.img', 'candidate-boot-a')
    write_image('vendor_boot_a', images / 'vendor_boot.img', 'candidate-vendor-a')
    unchanged = primary_and_backup('lun4-after-images', 'sde')
    assert unchanged == before_gpts[4], 'Image deployment unexpectedly changed GPT'

    response = root('select-a-through-hal', f'service call {SERVICE} 9 i32 0', output_validator=validate_service_parcel_output)
    assert b'00000000' in response
    assert b'00000000 00000000' in root('active-slot-confirm-a', f'service call {SERVICE} 1', output_validator=validate_service_parcel_output)

    primary, backup, sectors = primary_and_backup('lun4-active-a', 'sde')
    _, _, _, _, entries = validate(primary, 0, 1)
    part = entries['boot_a']
    report['slot_a_attributes_before_retry_limit'] = hex(part['attributes'])
    boot_a_bytes = (part['end'] - part['start'] + 1) * SECTOR
    assert boot_a_bytes == 96 * 1024 * 1024, f'Unexpected boot_a partition size: {boot_a_bytes} B (expected 96 MiB)'
    for label, raw, first, header in [('backup', backup, sectors - 34, sectors - 1),
                                      ('primary', primary, 0, 1)]:
        modified, changed = single_trial(raw, first, header)
        (out / f'lun4-one-trial-{label}.bin').write_bytes(modified)
        for index in sorted(changed, key=lambda i: (i == (header - first), i)):
            lba = first + index
            assert lba in (1, 2, 3, 4, sectors - 1, sectors - 5, sectors - 4, sectors - 3)
            data = modified[index * SECTOR:(index + 1) * SECTOR]
            root(f'one-trial-{label}-{lba}',
                 f'dd of=/dev/block/sde bs=1 seek={lba * SECTOR} count=4096 conv=notrunc,fsync status=none',
                 data=data)
        actual = root(
            f'one-trial-{label}-verify',
            f'dd if=/dev/block/sde bs=4096 skip={first} count=34 status=none',
            output_validator=validate_exact_bytes_output(GPT_READ_BYTES),
        )
        assert actual == modified
        gpt_check = verify_single_trial_gpt_readback(raw, actual, first, header)
        report.setdefault('gpt_readback_checks', {})[label] = gpt_check

    assert b'00000000 00000001' in root('a-bootable', f'service call {SERVICE} 6 i32 0', output_validator=validate_service_parcel_output)
    assert b'00000000 00000001' in root('b-bootable', f'service call {SERVICE} 6 i32 1', output_validator=validate_service_parcel_output)
    assert b'00000000 00000001' in root('b-successful-ready', f'service call {SERVICE} 7 i32 1', output_validator=validate_service_parcel_output)
    # Hard pre-reboot immutability re-check: prove Slot B images & LUN 5 (sdf) GPT were never touched!
    verify_slot_b_hashes('pre-reboot-b-hashes')
    report['b_images_verified_pre_reboot'] = True
    lun5_after = primary_and_backup('lun5-pre-reboot', 'sdf')
    assert lun5_after == before_gpts[5], 'SAFETY BLOCK: LUN 5 (sdf) GPT changed unexpectedly before reboot!'
    report['lun5_gpt_verified_pre_reboot'] = True
    root('tmpfs-stage-remove', 'rm -rf /dev/nxlog-sol3', required=False, retry_transient=False)
    report['single_a_trial_prepared'] = True
    report['reboot_requested'] = True
    save()

    print(f'ONE_XNU_A_TRIAL_START expected_id={expected_log_id} out={out}', flush=True)
    reb_info = issue_verified_reboot(
        command,
        root,
        boot_before=boot_before,
        probe_fn=lambda: probe_adb_boot_id(serial, timeout=5.0),
        last_cmd_getter=lambda: report['commands'][-1],
        err_bytes_getter=lambda lbl: (out / f'{lbl}.err').read_bytes() if (out / f'{lbl}.err').is_file() else b'',
        disconnect_timeout_s=args.reboot_disconnect_timeout,
        fallback_timeout_s=max(args.reboot_disconnect_timeout, DEFAULT_REBOOT_DISCONNECT_TIMEOUT_S),
    )
    report['reboot_verification'] = reb_info
    save()
    print(
        f'REBOOT_ISSUED_TO_SLOT_A method={reb_info["method"]} '
        f'fallback={reb_info["fallback_used"]} reason={reb_info["reason"]}',
        flush=True,
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
