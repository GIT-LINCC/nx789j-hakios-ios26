/*
 * Built-in XNU-12377 configuration for Apple hfs-715.120.4 (HFSX + Journal).
 * Explicitly disables CONFIG_PROTECT, QUOTA, CONFIG_SEARCHFS, and CONFIG_HFS_DIRLINK
 * regardless of global XNU BSD preprocessor flags.
 */
#ifndef _HFS_BUILTIN_CONFIG_H_
#define _HFS_BUILTIN_CONFIG_H_

#undef CONFIG_PROTECT
#define CONFIG_PROTECT 0
#undef QUOTA
#define QUOTA 0
#undef CONFIG_SEARCHFS
#define CONFIG_SEARCHFS 0
#undef CONFIG_HFS_DIRLINK
#define CONFIG_HFS_DIRLINK 0
#undef HFS_COMPRESSION
#define HFS_COMPRESSION 1
#undef FIFO
#define FIFO 1
#undef CONFIG_SECLUDED_RENAME
#define CONFIG_SECLUDED_RENAME 1
#define HFS_BUILTIN_XNU 1

#endif /* _HFS_BUILTIN_CONFIG_H_ */
