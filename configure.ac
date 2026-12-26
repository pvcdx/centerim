#                                               -*- Autoconf -*-
# Process this file with autoreconf -fi to produce a configure script.

AC_PREREQ([2.69])
AC_INIT([centerim], [4.24.2])
AC_CONFIG_SRCDIR([src/centerim.cc])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h])
AM_INIT_AUTOMAKE([1.15 foreign -Wall -Wno-portability -Wno-override subdir-objects tar-pax dist-xz])
m4_ifdef([AM_SILENT_RULES], [AM_SILENT_RULES([yes])])

AC_CANONICAL_HOST
AC_USE_SYSTEM_EXTENSIONS

########################
# Checks for programs. #
########################
AC_PROG_CC
AC_PROG_CXX
AC_PROG_RANLIB
AM_PROG_AR

# automake's default is "cru"; ar ignores the u nowadays, and says so each time
: ${ARFLAGS=cr}
AC_SUBST([ARFLAGS])
PKG_PROG_PKG_CONFIG([0.20])
m4_ifndef([PKG_CHECK_MODULES],
    [m4_fatal([pkg-config (pkg.m4) is needed to generate the configure script])])
AM_GNU_GETTEXT([external])
AM_GNU_GETTEXT_VERSION([0.19.8])
AM_ICONV

AC_LANG_PUSH([C++])
AC_MSG_CHECKING([whether $CXX supports C++17])
cim_cxx17=no
for cim_flag in "" "-std=gnu++17"; do
    cim_save_CXXFLAGS="$CXXFLAGS"
    CXXFLAGS="$CXXFLAGS $cim_flag"
    AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
	#if __cplusplus < 201703L
	#error too old
	#endif
	int main() { return 0; }]])], [cim_cxx17=yes], [])
    test "x$cim_cxx17" = "xyes" && break
    CXXFLAGS="$cim_save_CXXFLAGS"
done
AC_MSG_RESULT([$cim_cxx17])
if test "x$cim_cxx17" != "xyes"; then
    AC_MSG_ERROR([a C++17 compiler is required (GCC 8 or Clang 7 or newer)])
fi
AC_LANG_POP([C++])

##############
# Protocols. #
##############
# CIM_PROTO(shell name, option, description, default)
AC_DEFUN([CIM_PROTO], [
    AC_ARG_ENABLE([$2],
	[AS_HELP_STRING(m4_if([$4], [no], [--enable-$2], [--disable-$2]),
	    m4_if([$4], [no], [Build with $3 (service shut down, off by default)], [Build without $3]))],
	[build_$1="$enableval"], [build_$1="$4"])
])

CIM_PROTO([jabber],   [jabber],   [Jabber/XMPP], [yes])
CIM_PROTO([irc],      [irc],      [IRC], [yes])
CIM_PROTO([matrix],   [matrix],   [Matrix], [yes])
CIM_PROTO([mastodon], [mastodon], [Mastodon], [yes])
CIM_PROTO([telegram], [telegram], [Telegram (loads TDLib at run time)], [yes])
CIM_PROTO([signal],   [signal],   [Signal (runs signal-cli)], [yes])
CIM_PROTO([gg],       [gg],       [Gadu-Gadu], [yes])
CIM_PROTO([rss],      [rss],      [RSS reader], [yes])
CIM_PROTO([lj],       [lj],       [LiveJournal client], [yes])
CIM_PROTO([icq],      [icq],      [ICQ], [no])
CIM_PROTO([yahoo],    [yahoo],    [Yahoo! Messenger], [no])
CIM_PROTO([aim],      [aim],      [AIM], [no])
CIM_PROTO([msn],      [msn],      [MSN Messenger], [no])

AC_ARG_ENABLE([locales-fix],
    [AS_HELP_STRING([--disable-locales-fix],
	[disable the workaround for broken locales, which keeps some Chinese
	 and Japanese characters from disappearing])],
    [locales_fix="$enableval"], [locales_fix="yes"])

AC_ARG_WITH([ssl],
    [AS_HELP_STRING([--with-ssl=openssl|gnutls|no],
	[TLS library for the older protocols (default: openssl, then gnutls)])],
    [], [with_ssl=auto])
AC_ARG_WITH([fribidi],
    [AS_HELP_STRING([--with-fribidi], [enable Hebrew and Arabic support])],
    [], [with_fribidi=no])
AC_ARG_WITH([gpgme],
    [AS_HELP_STRING([--without-gpgme], [build without OpenPGP support in Jabber])],
    [], [with_gpgme=auto])
AC_ARG_WITH([libotr],
    [AS_HELP_STRING([--with-libotr], [enable Off-the-Record messaging in Jabber (libotr 4)])],
    [], [with_libotr=no])
AC_ARG_WITH([libjpeg],
    [AS_HELP_STRING([--without-libjpeg], [build without Gadu-Gadu registration tokens])],
    [], [with_libjpeg=auto])
AC_ARG_WITH([libXss],
    [AS_HELP_STRING([--with-libXss], [detect idle time through the X screen saver extension])],
    [], [with_libXss=no])

#############
# Libraries #
#############
PKG_CHECK_MODULES([CURL], [libcurl >= 7.68.0])
PKG_CHECK_MODULES([EXPAT], [expat])

# ncursesw, falling back to plain ncurses
PKG_CHECK_MODULES([CURSES], [ncursesw],
    [AC_DEFINE([HAVE_NCURSESW], [1], [Define if you have libncursesw])],
    [PKG_CHECK_MODULES([CURSES], [ncurses])])
cim_save_CPPFLAGS="$CPPFLAGS"
CPPFLAGS="$CPPFLAGS $CURSES_CFLAGS"
AC_CHECK_HEADER([ncursesw/cursesw.h],
    [AC_DEFINE([HAVE_NCURSESW_H], [1], [Define if you have ncursesw/cursesw.h])])
AC_CHECK_HEADER([ncurses.h],
    [AC_DEFINE([HAVE_NCURSES_H], [1], [Define if you have ncurses.h])],
    [AC_MSG_ERROR([ncurses.h was not found])])
CPPFLAGS="$cim_save_CPPFLAGS"

# TLS for connwrap
have_ssl=no
case "$with_ssl" in auto|yes|openssl)
    PKG_CHECK_MODULES([SSL], [openssl >= 1.1.0],
	[have_ssl=openssl
	 AC_DEFINE([HAVE_OPENSSL], [1], [use OpenSSL])], [:])
    ;;
esac
if test "x$have_ssl" = "xno"; then
    case "$with_ssl" in auto|yes|gnutls)
	PKG_CHECK_MODULES([SSL], [gnutls >= 3.6.3],
	    [have_ssl=gnutls
	     AC_DEFINE([HAVE_GNUTLS], [1], [use GnuTLS])], [:])
	;;
    esac
fi
if test "x$have_ssl" != "xno"; then
    AC_DEFINE([HAVE_SSL], [1], [TLS is available])
elif test "x$with_ssl" != "xno"; then
    AC_MSG_ERROR([neither OpenSSL nor GnuTLS was found (use --without-ssl to build without TLS)])
fi

if test "x$build_jabber" = "xyes"; then
    if test "x$have_ssl" = "xno"; then
	AC_MSG_ERROR([Jabber needs OpenSSL or GnuTLS (or use --disable-jabber)])
    fi

    cim_save_LIBS="$LIBS"
    LIBS="$LIBS $EXPAT_LIBS"
    AC_CHECK_FUNCS([XML_SetReparseDeferralEnabled])
    LIBS="$cim_save_LIBS"

    AC_MSG_CHECKING([for the resolver library])
    have_resolv=no
    for cim_lib in "" "-lresolv"; do
	LIBS="$cim_save_LIBS $cim_lib"
	AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/nameser.h>
#include <resolv.h>]], [[ns_msg m; ns_rr r; char b[256];
return ns_initparse((unsigned char *) b, 1, &m) + ns_parserr(&m, ns_s_an, 0, &r) +
    res_query("a", ns_c_in, ns_t_srv, (unsigned char *) b, 256) +
    dn_expand((unsigned char *) b, (unsigned char *) b, (unsigned char *) b, b, 256);]])],
	    [have_resolv=yes; RESOLV_LIBS="$cim_lib"; break])
    done
    LIBS="$cim_save_LIBS"
    AC_MSG_RESULT([$have_resolv $RESOLV_LIBS])
    if test "x$have_resolv" = "xno"; then
	AC_MSG_ERROR([the DNS resolver functions are needed for Jabber])
    fi
fi

have_fribidi=no
if test "x$with_fribidi" != "xno"; then
    PKG_CHECK_MODULES([FRIBIDI], [fribidi])
    AC_DEFINE([HAVE_FRIBIDI], [1], [has fribidi library])
    AC_DEFINE([KTOOL_USE_FRIBIDI], [1], [use fribidi in ktools])
    have_fribidi=yes
fi

have_gpgme=no
if test "x$with_gpgme" != "xno"; then
    PKG_CHECK_MODULES([GPGME], [gpgme >= 1.13.0],
	[have_gpgme=yes
	 AC_DEFINE([HAVE_GPGME], [1], [has gpgme library])],
	[if test "x$with_gpgme" != "xauto"; then
	    AC_MSG_ERROR([gpgme was asked for but not found])
	 fi])
fi

have_libotr=no
if test "x$with_libotr" != "xno"; then
    PKG_CHECK_MODULES([OTR], [libotr >= 4.0.0 libgcrypt])
    AC_DEFINE([HAVE_LIBOTR], [1], [define if you have libotr])
    have_libotr=yes
fi

if test "x$build_gg" = "xyes"; then
    PKG_CHECK_MODULES([GADU], [libgadu >= 1.11.0], [],
	[AC_MSG_WARN([libgadu was not found, building without Gadu-Gadu])
	 build_gg=no])
fi

have_libjpeg=no
if test "x$build_gg" = "xyes" && test "x$with_libjpeg" != "xno"; then
    AC_CHECK_HEADERS([jpeglib.h],
	[AC_CHECK_LIB([jpeg], [jpeg_start_decompress],
	    [AC_DEFINE([HAVE_LIBJPEG], [1], [define if you have libjpeg])
	     JPEG_LIBS="-ljpeg"
	     have_libjpeg=yes])])
fi
AC_SUBST([JPEG_LIBS])

# the JSON library is header only and shared by all of the new protocols
build_netproto=no
case "$build_matrix$build_mastodon$build_telegram$build_signal" in
*yes*)
    build_netproto=yes
    PKG_CHECK_MODULES([JSON], [nlohmann_json >= 3.7.0], [], [
	AC_LANG_PUSH([C++])
	AC_CHECK_HEADER([nlohmann/json.hpp], [],
	    [AC_MSG_ERROR([nlohmann-json (nlohmann-json3-dev, json-devel, nlohmann-json) is needed for Matrix, Mastodon, Telegram and Signal])])
	AC_LANG_POP([C++])])
    ;;
esac

if test "x$build_telegram" = "xyes"; then
    cim_save_LIBS="$LIBS"
    LIBS=""
    AC_SEARCH_LIBS([dlopen], [dl], [DL_LIBS="$LIBS"],
	[AC_MSG_ERROR([dlopen() is needed for Telegram (or use --disable-telegram)])])
    LIBS="$cim_save_LIBS"
fi
AC_SUBST([DL_LIBS])

if test "x$with_libXss" != "xno"; then
    PKG_CHECK_MODULES([XSS], [xscrnsaver x11])
    AC_DEFINE([HAVE_LIBXSS], [1], [define if you have Xss])
fi

# threads are used for Jabber file transfers and for all HTTP work
cim_save_LIBS="$LIBS"
LIBS=""
AC_SEARCH_LIBS([pthread_create], [pthread], [PTHREAD_LIBS="$LIBS"],
    [AC_MSG_ERROR([POSIX threads are required])])
LIBS="$cim_save_LIBS"
AC_SUBST([PTHREAD_LIBS])
AC_DEFINE([HAVE_THREAD], [1], [pthread library is available])

##################
# System checks. #
##################
AC_SYS_LARGEFILE
AC_FUNC_FSEEKO
AC_C_BIGENDIAN
AC_CHECK_SIZEOF([int])
AC_CHECK_SIZEOF([short])
AC_SEARCH_LIBS([socket], [socket])
AC_SEARCH_LIBS([gethostbyname], [nsl])
AC_STRUCT_TIMEZONE

AC_CHECK_HEADERS([sys/utsname.h strings.h string.h stdint.h inttypes.h unistd.h ftw.h sys/vfs.h sys/statvfs.h])
AC_CHECK_FUNC([uname], [AC_DEFINE([HAVE_UNAME], [1], [check uname function])])
AC_DEFINE([HAVE_SSTREAM], [1], [the C++ library has <sstream>])
AC_DEFINE([STDC_HEADERS], [1], [ANSI C headers are available])
AC_CHECK_FUNCS([inet_aton memcpy setenv snprintf strchr vsnprintf asprintf])

AC_CHECK_TYPE([socklen_t], [],
    [AC_DEFINE([socklen_t], [int], [Define type of socklen_t for systems missing it])],
    [[#include <sys/types.h>
#include <sys/socket.h>]])

case "$host_os" in
    darwin*) LIBS="$LIBS -flat_namespace" ;;
esac

############################
# Protocol related results #
############################
# LiveJournal friends are read through the RSS reader
test "x$build_lj" = "xyes" && build_rss=yes

if test "x$build_irc" = "xyes" || test "x$build_aim" = "xyes"; then
    build_firetalk=yes
fi

AM_CONDITIONAL([BUILD_YAHOO], [test "x$build_yahoo" = "xyes"])
AM_CONDITIONAL([BUILD_FIRETALK], [test "x$build_firetalk" = "xyes"])
AM_CONDITIONAL([BUILD_JABBER], [test "x$build_jabber" = "xyes"])
AM_CONDITIONAL([BUILD_MSN], [test "x$build_msn" = "xyes"])
AM_CONDITIONAL([HAVE_LIBOTR], [test "x$have_libotr" = "xyes"])

AS_IF([test "x$build_icq" = "xyes"], [AC_DEFINE([BUILD_ICQ], [1], [build with ICQ support])])
AS_IF([test "x$build_yahoo" = "xyes"], [AC_DEFINE([BUILD_YAHOO], [1], [build with yahoo support])])
AS_IF([test "x$build_aim" = "xyes"], [AC_DEFINE([BUILD_AIM], [1], [build with aim support])])
AS_IF([test "x$build_msn" = "xyes"], [AC_DEFINE([BUILD_MSN], [1], [build with MSN support])])
AS_IF([test "x$build_irc" = "xyes"], [AC_DEFINE([BUILD_IRC], [1], [build with irc support])])
AS_IF([test "x$build_jabber" = "xyes"], [AC_DEFINE([BUILD_JABBER], [1], [build with jabber support])])
AS_IF([test "x$build_gg" = "xyes"], [AC_DEFINE([BUILD_GADU], [1], [build with gadu-gadu support])])
AS_IF([test "x$build_rss" = "xyes"], [AC_DEFINE([BUILD_RSS], [1], [build the integrated rss feeds reader])])
AS_IF([test "x$build_lj" = "xyes"], [AC_DEFINE([BUILD_LJ], [1], [build the integrated livejournal client])])
AS_IF([test "x$build_matrix" = "xyes"], [AC_DEFINE([BUILD_MATRIX], [1], [build with Matrix support])])
AS_IF([test "x$build_mastodon" = "xyes"], [AC_DEFINE([BUILD_MASTODON], [1], [build with Mastodon support])])
AS_IF([test "x$build_telegram" = "xyes"], [AC_DEFINE([BUILD_TELEGRAM], [1], [build with Telegram support])])
AS_IF([test "x$build_signal" = "xyes"], [AC_DEFINE([BUILD_SIGNAL], [1], [build with Signal support])])
AS_IF([test "x$build_netproto" = "xyes"], [AC_DEFINE([BUILD_NETPROTO], [1], [build the parts shared by the JSON based protocols])])
AS_IF([test "x$locales_fix" != "xno"], [AC_DEFINE([LOCALES_HACK], [1], [enables workaround for broken locales])])

# Every directory sees the same external libraries.
CIM_CFLAGS="$CURL_CFLAGS $EXPAT_CFLAGS $CURSES_CFLAGS $SSL_CFLAGS $FRIBIDI_CFLAGS $GPGME_CFLAGS $OTR_CFLAGS $GADU_CFLAGS $JSON_CFLAGS $XSS_CFLAGS"
CIM_LIBS="$CURL_LIBS $EXPAT_LIBS $CURSES_LIBS $SSL_LIBS $FRIBIDI_LIBS $GPGME_LIBS $OTR_LIBS $GADU_LIBS $JPEG_LIBS $XSS_LIBS $DL_LIBS $RESOLV_LIBS $PTHREAD_LIBS $LTLIBINTL $LTLIBICONV"
CPPFLAGS="$CPPFLAGS $CIM_CFLAGS"
AC_SUBST([CIM_LIBS])

########################
# Create output files. #
########################
AC_CONFIG_FILES([Makefile
                 connwrap/Makefile
                 firetalk/Makefile
                 kkconsui/Makefile
                 kkconsui/include/Makefile
                 kkconsui/src/Makefile
                 kkstrtext/Makefile
                 kksystr/Makefile
                 kksystr/include/Makefile
                 kksystr/src/Makefile
                 libicq2000/Makefile
                 libicq2000/libicq2000/Makefile
                 libicq2000/src/Makefile
                 libjabber/Makefile
                 libmsn/Makefile
                 libmsn/msn/Makefile
                 libyahoo2/Makefile
                 misc/Makefile
                 share/Makefile
                 src/Makefile
                 src/hooks/Makefile
                 po/Makefile.in])

AC_OUTPUT

AC_MSG_NOTICE([

  centerim $VERSION
  Install prefix        $prefix
  TLS library           $have_ssl
  OpenPGP (gpgme)       $have_gpgme
  OTR (libotr)          $have_libotr

  Jabber/XMPP           $build_jabber
  IRC                   $build_irc
  Matrix                $build_matrix
  Mastodon              $build_mastodon
  Telegram              $build_telegram
  Signal                $build_signal
  Gadu-Gadu             $build_gg
  RSS reader            $build_rss
  LiveJournal           $build_lj
  ICQ, Yahoo, AIM, MSN  $build_icq, $build_yahoo, $build_aim, $build_msn (services shut down)
])
