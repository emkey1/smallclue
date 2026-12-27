#ifndef SMALLCLUE_PS_APP_H
#define SMALLCLUE_PS_APP_H

#include <stdbool.h>

/* Everything ps has to say comes from /proc. Where there is none, *no_proc is
 * set and nothing has been printed. `bold`: a terminal that wants its header
 * marked. */
int smallcluePsMain(int argc, char **argv, bool bold, bool *no_proc);

#endif /* SMALLCLUE_PS_APP_H */
