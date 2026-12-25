AM_CXXFLAGS = -Wno-write-strings

libhooks_a_CPPFLAGS = -I$(top_srcdir)/src -I$(top_srcdir)/src/hooks -I$(top_srcdir)/connwrap -I$(top_srcdir)/firetalk -I$(top_srcdir)/kkconsui -I$(top_srcdir)/kkconsui/include -I$(top_srcdir)/kkstrtext -I$(top_srcdir)/kksystr -I$(top_srcdir)/kksystr/include -I$(top_srcdir)/libicq2000 -I$(top_srcdir)/libicq2000/libicq2000 -I$(top_srcdir)/libjabber -I$(top_srcdir)/libmsn -I$(top_srcdir)/libyahoo2
noinst_LIBRARIES = libhooks.a
libhooks_a_SOURCES = abstracthook.cc rsshook.cc ljhook.cc jabberhook.cc irchook.cc \
	gaduhook.cc icqhook.cc yahoohook.cc aimhook.cc msnhook.cc httpqueue.cc \
	nethook.cc xmpplogin.cc xmpptls.cc matrixhook.cc mastodonhook.cc telegramhook.cc signalhook.cc
noinst_HEADERS = abstracthook.h rsshook.h ljhook.h jabberhook.h irchook.h \
	gaduhook.h icqhook.h yahoohook.h aimhook.h msnhook.h httpqueue.h \
	nethook.h xmpplogin.h xmpptls.h matrixhook.h mastodonhook.h telegramhook.h signalhook.h
