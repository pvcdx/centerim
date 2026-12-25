#ifndef __RSSHOOK_H__
#define __RSSHOOK_H__

#include "abstracthook.h"

#ifdef BUILD_RSS

#include "httpqueue.h"
#include "src/Xml.h"

using ::XmlNode;
using ::XmlLeaf;
using ::XmlBranch;

class rsshook: public abstracthook {
    protected:
	httpqueue http;
	time_t timer_check;

	void fetched(const httpresponse &resp);

	void fetchRSSParam(string &base, XmlBranch *i, const string &enc,
			   const string &name, const string &attr, const string &title,
			   const string &postfix = "\n");

    public:
	static void parsedocument(const httpresponse &resp, icqcontact *c);

    public:
	rsshook();
	~rsshook();

	void exectimers();
	void main();
	bool send(const imevent &ev);

	void getsockets(fd_set &rfds, fd_set &wfds, fd_set &efds, int &hsocket) const;
	bool isoursocket(fd_set &rfds, fd_set &wfds, fd_set &efds) const;

	bool online() const;
	bool logged() const;
	bool isconnecting() const;
	bool enabled() const;

	void requestinfo(const imcontact &c);
	void requestversion(const imcontact &c);
	void ping(const imcontact &c);

	void sendnewuser(const imcontact &ic);
	void removeuser(const imcontact &ic);
};

extern rsshook rhook;

#endif

#endif
