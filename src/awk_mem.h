#ifndef SMALLCLUE_AWK_MEM_H
#define SMALLCLUE_AWK_MEM_H

#include <stddef.h>

/* Memory awk cannot go on without. These never return NULL: when the
 * allocation fails awk prints "awk: out of memory" and the command ends
 * with status 2, from wherever it was. */
void *awkGrow(void *ptr, size_t size);
void *awkAlloc(size_t size);
void *awkCalloc(size_t count, size_t size);
char *awkStrdup(const char *s);
char *awkStrndup(const char *s, size_t n);

/* Runs body(arg) as the awk command that awkGrow and awkAlloc end. */
int awkRunGuarded(int (*body)(void *arg), void *arg);

#endif
