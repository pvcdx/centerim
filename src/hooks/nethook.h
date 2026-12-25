#ifndef __NETHOOK_H__
#define __NETHOOK_H__

#include <config.h>

#ifdef BUILD_NETPROTO

#include <nlohmann/json.hpp>

#include <deque>

#include "abstracthook.h"
#include "httpqueue.h"

/*
*
* What Matrix, Mastodon, Telegram and Signal have in common.
*
* Contacts are identified by a string. Rooms and groups are channels for the
* user interface, so their identifiers start with a "#". All text inside the
* hooks is UTF-8, it is converted when it is handed to or taken from the rest
* of the program.
*
*/

typedef nlohmann::json json;
typedef std::initializer_list<const char *> jsonpath;

/* Lenient access: anything that is missing or has another type comes back as
 * null, an empty string or the default, whatever the server has sent. */
const json &jget(const json &j, jsonpath path);
string jstr(const json &j, jsonpath path);
long long jint(const json &j, jsonpath path, long long def = 0);
bool jbool(const json &j, jsonpath path, bool def = false);

/* never throws, invalid UTF-8 is replaced */
string jdump(const json &j);
json jparse(const string &text);

class nethook: public abstracthook {
    protected:
	httpqueue http;
	bool fonline, flogged;
	imstatus ourstatus;

	/* set while a contact is changed because of the server, so that the
	 * change isn't taken for a wish of the user */
	bool internal;

	struct internalchange {
	    nethook &h;
	    bool saved;
	    internalchange(nethook &ah): h(ah), saved(ah.internal) { h.internal = true; }
	    ~internalchange() { h.internal = saved; }
	};

	/* the newest message in each chat that the other side doesn't yet
	 * know to be read: contact -> what markread() needs */
	map<string, string> unseen;

	/* notifications that are to follow the event being sent */
	deque<pair<string, string> > notices;
	void notifylater(const string &id, const string &text);

	nethook(protocolname aproto);

	void logline(const string &text) const;

	/* conversion between UTF-8 and the local character set. text that
	 * comes from the network is cleaned from control characters */
	string toutf(const string &text) const;
	string fromutf(const string &text) const;

	/* what a "/" in the identifier turns into, since the contacts are
	 * kept in directories */
	static string idtonick(const string &id);
	static string nicktoid(const string &nick);

	imcontact desc(const string &id) const { return imcontact(idtonick(id), proto); }
	icqcontact *find(const string &id) const;

	/* get the contact or add it to the list */
	icqcontact *obtain(const string &id, const string &name = "");

	/* the name was changed on the server. a name that the user gave to
	 * the contact is left alone */
	void rename(const string &id, const string &name);

	void setcontactstatus(const string &id, imstatus st);
	void alloffline();

	/* a message was received, or sent by the user from another device */
	void received(const string &id, const string &text, time_t sent = 0, bool outgoing = false);
	void notify(const string &id, const string &text);

	/* show the contacts found: identifier, line in the list */
	void showfound(const vector<pair<string, string> > &lst, bool members = false);
	void clearfound();

	void setparam(const string &key, const string &value);
	string getparam(const string &key) const;

	void loggedin();

	/* the connection is gone, it will be tried again */
	void lost(const string &reason);

	/* logging in makes no sense until the user does something */
	void refused(const string &reason);

	/* to be implemented by the protocols */
	virtual void cutoff() { }                       /* drop the connection */
	virtual void sendstatus(imstatus st) { }        /* tell the server our status */
	virtual void markread(const string &id, const string &mark) { }
	virtual bool pending() const { return false; }  /* messages on their way? */
	virtual void postponeall() { }                  /* keep them for the next time */

    public:
	void init();

	void disconnect();
	void exectimers();
	void main();

	void getsockets(fd_set &rfds, fd_set &wfds, fd_set &efds, int &hsocket) const;
	bool isoursocket(fd_set &rfds, fd_set &wfds, fd_set &efds) const;

	bool online() const { return fonline; }
	bool logged() const { return fonline && flogged; }
	bool isconnecting() const { return fonline && !flogged; }
	bool enabled() const { return true; }

	void shutdown();

	void setautostatus(imstatus st);
	imstatus getstatus() const { return logged() ? ourstatus : offline; }
};

#endif

#endif
