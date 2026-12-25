AM_CXXFLAGS = -Wno-write-strings

centerim_CPPFLAGS = -I$(top_srcdir)/src -I$(top_srcdir)/src/hooks -I$(top_srcdir)/connwrap -I$(top_srcdir)/firetalk -I$(top_srcdir)/kkconsui -I$(top_srcdir)/kkconsui/include -I$(top_srcdir)/kkstrtext -I$(top_srcdir)/kksystr -I$(top_srcdir)/kksystr/include -I$(top_srcdir)/libicq2000 -I$(top_srcdir)/libicq2000/libicq2000 -I$(top_srcdir)/libjabber -I$(top_srcdir)/libmsn -I$(top_srcdir)/libyahoo2
bin_PROGRAMS = centerim
centerim_SOURCES = centerim.cc icqcontact.cc icqgroups.cc eventmanager.cc icqdialogs.cc icqhist.cc imexternal.cc imcontact.cc imlogger.cc accountmanager.cc icqcontacts.cc icqmlist.cc icqcommon.cc imcontroller.cc icqconf.cc imevents.cc impgp.cc icqface.cc centermain.cc icqgroup.cc captcha.cc git-version.cc
centerim_LDADD = hooks/libhooks.a
if HAVE_LIBOTR
centerim_SOURCES += imotr.cc
endif
if BUILD_FIRETALK
centerim_LDADD += $(top_builddir)/firetalk/libfiretalk.a
endif
if BUILD_JABBER
centerim_LDADD += $(top_builddir)/libjabber/liblibjabber.a
endif
if BUILD_MSN
centerim_LDADD += $(top_builddir)/libmsn/liblibmsn.a
endif
if BUILD_YAHOO
centerim_LDADD += $(top_builddir)/libyahoo2/liblibyahoo2.a
endif
centerim_LDADD += \
	$(top_builddir)/kkconsui/libkkconsui.a \
	$(top_builddir)/kkstrtext/libkkstrtext.a \
	$(top_builddir)/kksystr/libkksystr.a \
	$(top_builddir)/libicq2000/liblibicq2000.a \
	$(top_builddir)/connwrap/libconnwrap.a \
	$(CIM_LIBS)
SUBDIRS = hooks
EXTRA_DIST = centerim.cc icqcontact.cc icqgroups.cc eventmanager.cc icqdialogs.cc icqhist.cc imexternal.cc imcontact.cc imlogger.cc accountmanager.cc icqcontacts.cc icqmlist.cc imcontroller.cc icqconf.cc imevents.cc impgp.cc imotr.cc icqface.cc centermain.cc icqgroup.cc icqmlist.h imcontroller.h icqcommon.h icqcontacts.h centerim.h icqgroup.h imcontact.h accountmanager.h eventmanager.h imevents.h icqcontact.h imlogger.h icqconf.h impgp.h imotr.h icqface.h icqgroups.h icqhist.h imexternal.h captcha.h
centerim_CPPFLAGS += -DSHARE_DIR=\"$(pkgdatadir)\" -DLOCALEDIR=\"$(localedir)\"

