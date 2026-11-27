#include "hfs_builtin_config.h"
#include <stdint.h>
#include <stddef.h>
#include <sys/cdefs.h>
#include <sys/types.h>
#include <stdbool.h>
#include <mach/kern_return.h>
#include "hfs_iokit.h"

#ifndef panic_on_assert
bool panic_on_assert = false;
#endif

int
hfs_is_ejectable(__unused const char *cdev_name)
{
	return 0;
}

void
hfs_iterate_media_with_content(__unused const char *content_uuid_cstring,
    __unused int (*func)(const char *bsd_name, const char *uuid_str, void *arg),
    __unused void *arg)
{
}

kern_return_t
hfs_get_platform_serial_number(char *serial_number_str, uint32_t len)
{
	if (len > 0 && serial_number_str != NULL) {
		serial_number_str[0] = '\0';
	}
	return KERN_NOT_SUPPORTED;
}
