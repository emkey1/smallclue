#include "smallclue.h"

#include <stddef.h>

#ifdef SMALLCLUE_STATIC
#include <features.h>
#ifdef __GLIBC__
#include <nss.h>
#endif
#endif

int main(int argc, char **argv) {
#if defined(SMALLCLUE_STATIC) && defined(__GLIBC__)
    /* For a user or a group that isn't in the files glibc loads the modules nsswitch.conf names, and a static program
     * that loads one may crash: Ubuntu 26.04's libnss_systemd ended even `ls -l` of a file nobody owns any more. */
    static const char *const databases[] = {"passwd", "group", "shadow", "gshadow", "initgroups"};
    for (size_t i = 0; i < sizeof(databases) / sizeof(databases[0]); ++i) {
        __nss_configure_lookup(databases[i], "files");
    }
#endif
    return smallclueMain(argc, argv);
}
