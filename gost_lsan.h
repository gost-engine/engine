/*
 * Leak check before the module is unloaded.
 *
 * LeakSanitizer looks for leaks when the process exits. OpenSSL has unloaded
 * the module by then, and the report has "<unknown module>" instead of the
 * functions and lines of the module. One more check, at the end of the
 * teardown, prints them. It does not stop the program: the check at the exit
 * finds the same leaks and makes the exit code.
 *
 * Does nothing without AddressSanitizer.
 *
 * This file is distributed under the same license as OpenSSL
 */
#ifndef GOST_LSAN_H
# define GOST_LSAN_H

/* GCC defines __SANITIZE_ADDRESS__, not all the versions of clang do */
# if defined(__linux__)
#  if defined(__SANITIZE_ADDRESS__)
#   define GOST_LSAN
#  elif defined(__has_feature)
#   if __has_feature(address_sanitizer)
#    define GOST_LSAN
#   endif
#  endif
# endif

# ifdef GOST_LSAN
#  include <sanitizer/lsan_interface.h>
#  define GOST_LEAK_CHECK() ((void)__lsan_do_recoverable_leak_check())
# else
#  define GOST_LEAK_CHECK() ((void)0)
# endif

#endif
