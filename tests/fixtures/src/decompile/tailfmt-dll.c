#include <stdarg.h>
#include <stdio.h>
int set_error(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vprintf(fmt, ap); va_end(ap); return -1; }
