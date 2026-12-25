#ifndef __XMPPLOGIN_H__
#define __XMPPLOGIN_H__

#include <config.h>

#ifdef BUILD_JABBER

#include <memory>
#include <string>
#include <vector>

class tlsconn;

/*
*
* Everything that happens before the first message: finding the server,
* connecting to it, encryption, logging in and choosing the resource. It runs
* on a thread of its own, the interface only waits for a descriptor.
*
*/

struct xmppparams {
    std::string domain, user, password, resource;

    std::string host;           /* where to connect to, if not left to DNS */
    int port;
    bool directtls;             /* TLS from the first byte at that port */

    bool allowplaintext;        /* go on without encryption if there's none */
    std::string pin;            /* a certificate that is accepted as it is */

    std::string proxyhost, proxyuser, proxypass, bindhost;
    int proxyport;

    bool registration;          /* create the account instead of logging in */

    xmppparams(): port(0), directtls(false), allowplaintext(false), proxyport(0), registration(false) {}
};

/* a connection to a server, never blocks */
class xmppconn {
    public:
	int fd;
	std::unique_ptr<tlsconn> tls;
	std::string outbuf;
	std::string leftover;   /* received, but not processed yet */
	std::string jid;        /* as the server sees us */

	xmppconn();
	~xmppconn();

	/* a number of bytes, 0 at the end, -1 for an error, -2 to try later */
	int read(char *buf, int len);

	/* the data is kept until it can be sent. false if the connection broke */
	bool write(const char *buf, int len);
	bool flush();
	bool wantwrite() const { return !outbuf.empty(); }

	/* wait a moment for the rest to be sent */
	void finish(int msec);
};

struct xmppresult {
    std::unique_ptr<xmppconn> conn;     /* empty if it failed */
    std::string error;
    bool permanent;                     /* trying again makes no sense */
    std::string rejected;               /* fingerprint of a certificate that isn't trusted */

    xmppresult(): permanent(false) {}
};

class xmpplogin {
    public:
	struct shared;

    private:
	std::shared_ptr<shared> s;

    public:
	xmpplogin();
	~xmpplogin();

	bool start(const xmppparams &params);
	void cancel();
	bool active() const { return (bool) s; }

	int getfd() const;

	/* true if it is over */
	bool getresult(xmppresult &r);

	/* messages for the debug log */
	std::vector<std::string> getlog();
};

#endif

#endif
