/**********************************************************************
 *                     gost_visibility.h                              *
 *         This file is distributed under the same license as OpenSSL *
 *                                                                    *
 *   GOST_INTERNAL: for the functions and data that the files of the  *
 *   engine and the provider share, but that are not part of their    *
 *   interface: they are not exported from the shared libraries (ELF  *
 *   hidden visibility). A DLL exports nothing unless asked to.       *
 **********************************************************************/
#ifndef GOST_VISIBILITY_H
# define GOST_VISIBILITY_H

# if (defined(__GNUC__) || defined(__clang__)) \
    && !defined(_WIN32) && !defined(__CYGWIN__)
#  define GOST_INTERNAL __attribute__((visibility("hidden")))
# else
#  define GOST_INTERNAL
# endif

#endif
