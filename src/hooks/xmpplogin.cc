/*
*
* connecting and logging in to XMPP servers
*
* This program is free software; you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation; either version 2 of the License, or (at
* your option) any later version.
*
* This program is distributed in the hope that it will be useful, but
* WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
* General Public License for more details.
*
*/

#include "nethook.h"

#include "xmpplogin.h"

#ifdef BUILD_JABBER

#include "xmpptls.h"

#include <atomic>
#include <map>
#include <mutex>
#include <thread>

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <resolv.h>
#include <signal.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>

#include <expat.h>

using std::string;
using std::vector;
using std::map;

#define CONNECT_WAIT    10              /* seconds for every address */
#define LOGIN_WAIT      30              /* seconds for everything after that */
#define MAX_STANZA      (1024*1024)     /* no server needs more to log in */
#define MAX_ITERATIONS  10000000
#define MIN_ITERATIONS  4096

#define NS_STREAM       "http://etherx.jabber.org/streams"
#define NS_TLS          "urn:ietf:params:xml:ns:xmpp-tls"
#define NS_SASL         "urn:ietf:params:xml:ns:xmpp-sasl"
#define NS_BIND         "urn:ietf:params:xml:ns:xmpp-bind"
#define NS_SESSION      "urn:ietf:params:xml:ns:xmpp-session"
#define NS_STANZAS      "urn:ietf:params:xml:ns:xmpp-stanzas"
#define NS_STREAMS      "urn:ietf:params:xml:ns:xmpp-streams"
#define NS_CLIENT       "jabber:client"
#define NS_IQAUTH       "jabber:iq:auth"
#define NS_IQREGISTER   "jabber:iq:register"
#define NS_REGFEATURE   "http://jabber.org/features/iq-register"

struct xmpplogin::shared {
    std::atomic<bool> cancelled;
    std::mutex lock;
    int notify[2];

    bool done;
    xmppresult result;
    vector<string> log;

    shared(): cancelled(false), done(false) { notify[0] = notify[1] = -1; }

    ~shared() {
	if(notify[0] != -1) close(notify[0]);
	if(notify[1] != -1) close(notify[1]);
    }

    void wakeup() {
	char c = 0;
	if(::write(notify[1], &c, 1) < 0) { }
    }
};

// -- the connection ----------------------------------------------------------

xmppconn::xmppconn(): fd(-1) {
}

xmppconn::~xmppconn() {
    if(tls) tls->bye();
    tls.reset();
    if(fd != -1) close(fd);
}

int xmppconn::read(char *buf, int len) {
    if(!leftover.empty()) {
	int n = std::min((size_t) len, leftover.size());
	memcpy(buf, leftover.data(), n);
	leftover.erase(0, n);
	return n;
    }

    if(tls) {
	int r = tls->read(buf, len);
	return r == tlsconn::tlsWantRead || r == tlsconn::tlsWantWrite ? -2 : r;
    }

    ssize_t r = recv(fd, buf, len, 0);
    if(r < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -2 : -1;
    return r;
}

bool xmppconn::flush() {
    while(!outbuf.empty()) {
	ssize_t r;

	if(tls) {
	    r = tls->write(outbuf.data(), std::min(outbuf.size(), (size_t) 16384));
	    if(r == tlsconn::tlsWantRead || r == tlsconn::tlsWantWrite) return true;
	} else {
	    r = send(fd, outbuf.data(), outbuf.size(), MSG_NOSIGNAL);
	    if(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
	}

	if(r <= 0) return false;
	outbuf.erase(0, r);
    }

    return true;
}

bool xmppconn::write(const char *buf, int len) {
    outbuf.append(buf, len);
    return flush();
}

void xmppconn::finish(int msec) {
    while(msec > 0 && !outbuf.empty()) {
	struct pollfd p = { fd, POLLOUT, 0 };
	poll(&p, 1, 100);
	msec -= 100;
	if(!flush()) break;
    }
}

// -- XML ---------------------------------------------------------------------

struct element {
    string ns, name, text;
    map<string, string> attrs;
    vector<element> children;

    const element *child(const string &aname, const string &ans = "") const {
	for(vector<element>::const_iterator i = children.begin(); i != children.end(); ++i)
	    if(i->name == aname && (ans.empty() || i->ns == ans)) return &*i;
	return 0;
    }

    string attr(const string &aname) const {
	map<string, string>::const_iterator i = attrs.find(aname);
	return i == attrs.end() ? "" : i->second;
    }
};

static string escape(const string &text) {
    string r;

    for(size_t i = 0; i < text.size(); i++)
    switch(text[i]) {
	case '&': r += "&amp;"; break;
	case '<': r += "&lt;"; break;
	case '>': r += "&gt;"; break;
	case '\'': r += "&apos;"; break;
	case '"': r += "&quot;"; break;
	default: r += text[i];
    }

    return r;
}

static string quoted(const string &text) {
    return "'" + escape(text) + "'";
}

/* Takes the elements of a stream one by one. */
class streamparser {
    private:
	XML_Parser parser;
	vector<element> stack;
	bool isopen, failed;

	static void split(const char *name, element &e) {
	    const char *p = strchr(name, '\n');
	    if(p) { e.ns = string(name, p-name); e.name = p+1; } else e.name = name;
	}

	static void onstart(void *arg, const char *name, const char **attrs) {
	    streamparser *s = static_cast<streamparser *>(arg);
	    element e;

	    split(name, e);
	    for( ; *attrs; attrs += 2) e.attrs[attrs[0]] = attrs[1];

	    if(!s->isopen) {
		s->isopen = true;
		s->root = e;
		if(e.name != "stream" || e.ns != NS_STREAM) s->fail();
	    } else if(s->stack.size() < 64) {
		s->stack.push_back(e);
	    } else {
		s->fail();
	    }
	}

	static void onend(void *arg, const char *) {
	    streamparser *s = static_cast<streamparser *>(arg);

	    if(s->stack.empty()) {
		s->closed = true;
		return;
	    }

	    element e = s->stack.back();
	    s->stack.pop_back();

	    if(s->stack.empty()) s->ready.push_back(e);
		else s->stack.back().children.push_back(e);
	}

	static void ontext(void *arg, const char *text, int len) {
	    streamparser *s = static_cast<streamparser *>(arg);
	    if(!s->stack.empty()) s->stack.back().text.append(text, len);
	}

	/* not allowed in XMPP */
	static void ondoctype(void *arg, const char *, const char *, const char *, int) {
	    static_cast<streamparser *>(arg)->fail();
	}

	void fail() {
	    failed = true;
	    XML_StopParser(parser, XML_FALSE);
	}

	streamparser(const streamparser &);
	streamparser &operator=(const streamparser &);

    public:
	element root;
	vector<element> ready;
	bool closed;

	streamparser(): parser(XML_ParserCreateNS("UTF-8", '\n')), isopen(false), failed(false), closed(false) {
	    XML_SetUserData(parser, this);
	    XML_SetElementHandler(parser, &onstart, &onend);
	    XML_SetCharacterDataHandler(parser, &ontext);
	    XML_SetStartDoctypeDeclHandler(parser, &ondoctype);
#ifdef HAVE_XML_SETREPARSEDEFERRALENABLED
	    /* else the end of an element may only be noticed much later */
	    XML_SetReparseDeferralEnabled(parser, XML_FALSE);
#endif
	}

	~streamparser() { XML_ParserFree(parser); }

	bool feed(const string &data) {
	    return !failed && XML_Parse(parser, data.data(), data.size(), 0) == XML_STATUS_OK && !failed;
	}

	bool opened() const { return isopen; }
};

// -- the way in --------------------------------------------------------------

struct failure {
    string text;
    bool permanent, nextserver;

    failure(const string &atext, bool apermanent = false, bool anext = false)
	: text(atext), permanent(apermanent), nextserver(anext) {}
};

struct candidate {
    string host;
    int port, priority, weight;
    bool direct, bygivenname;

    candidate(const string &ahost, int aport, bool adirect, bool given = false)
	: host(ahost), port(aport), priority(0), weight(0), direct(adirect), bygivenname(given) {}

    bool operator < (const candidate &c) const {
	return priority != c.priority ? priority < c.priority : weight > c.weight;
    }
};

class session {
    private:
	std::shared_ptr<xmpplogin::shared> s;
	const xmppparams &params;
	std::unique_ptr<xmppconn> conn;
	std::unique_ptr<streamparser> parser;
	string inbuf;
	element features;
	string streamid;
	time_t deadline;
	bool secure;

	void debug(const string &text);

	void waitfor(int fd, short events);
	void waitfor(tlsconn::result r) { waitfor(conn->fd, r == tlsconn::tlsWantWrite ? POLLOUT : POLLIN); }

	void lookup(const char *service, bool direct, vector<candidate> &lst);
	vector<candidate> getcandidates();

	void connect(const string &host, int port);
	void connecttoproxy(const string &host, int port);
	void starttls(const candidate &c);

	void send(const string &data);
	void receive();
	element next();
	element query(const string &data);
	void openstream();
	string iqerror(const element &e) const;

	void login(const candidate &c);
	void sasl();
	void scram(hashtype type, const string &name);
	void plain();
	element sendauth(const string &data);
	void saslfailure(const element &e);
	void oldlogin();
	void bind();
	void registeraccount();

    public:
	string rejected;

	session(const std::shared_ptr<xmpplogin::shared> &as, const xmppparams &p)
	    : s(as), params(p), deadline(0), secure(false) {}

	std::unique_ptr<xmppconn> run();
};

void session::debug(const string &text) {
    std::lock_guard<std::mutex> guard(s->lock);
    s->log.push_back(text);
    s->wakeup();
}

void session::waitfor(int fd, short events) {
    for(;;) {
	struct pollfd p = { fd, events, 0 };

	if(s->cancelled) throw failure("cancelled", true);
	if(time(0) > deadline) throw failure("the server doesn't answer", false, true);
	if(poll(&p, 1, 200) > 0) break;
    }
}

// -- finding the server

void session::lookup(const char *service, bool direct, vector<candidate> &lst) {
    unsigned char buf[8192];
    string name = string(service) + "._tcp." + params.domain;
    ns_msg msg;

    int len = res_query(name.c_str(), ns_c_in, ns_t_srv, buf, sizeof(buf));
    if(len <= 0 || len > (int) sizeof(buf) || ns_initparse(buf, len, &msg) < 0) return;

    for(int i = 0; i < ns_msg_count(msg, ns_s_an); i++) {
	ns_rr rr;
	char host[NS_MAXDNAME];

	if(ns_parserr(&msg, ns_s_an, i, &rr) < 0 || ns_rr_type(rr) != ns_t_srv || ns_rr_rdlen(rr) < 7) continue;
	const unsigned char *d = ns_rr_rdata(rr);
	if(dn_expand(ns_msg_base(msg), ns_msg_end(msg), d+6, host, sizeof(host)) < 0) continue;

	/* a single dot means that there is no such service */
	if(!*host || !strcmp(host, ".")) continue;

	candidate c(host, d[4] << 8 | d[5], direct);
	c.priority = d[0] << 8 | d[1];
	c.weight = d[2] << 8 | d[3];
	lst.push_back(c);
    }
}

vector<candidate> session::getcandidates() {
    vector<candidate> r;

    if(!params.host.empty()) {
	r.push_back(candidate(params.host, params.port, params.directtls, true));
	return r;
    }

    lookup("_xmpps-client", true, r);
    lookup("_xmpp-client", false, r);
    std::stable_sort(r.begin(), r.end());
    if(r.size() > 6) r.erase(r.begin()+6, r.end());

    if(r.empty()) r.push_back(candidate(params.domain, 5222, false));
    return r;
}

// -- connecting

void session::connect(const string &host, int port) {
    struct addrinfo hints, *res = 0;
    string reason = "no address";

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int r = getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res);
    if(s->cancelled) {
	if(!r) freeaddrinfo(res);
	throw failure("cancelled", true);
    }
    if(r) throw failure(host + ": " + gai_strerror(r), false, true);

    std::unique_ptr<struct addrinfo, void (*)(struct addrinfo *)> guard(res, &freeaddrinfo);

    for(struct addrinfo *a = res; a; a = a->ai_next) {
	int fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol), one = 1;
	if(fd == -1) continue;

	conn.reset(new xmppconn);
	conn->fd = fd;
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

	if(!params.bindhost.empty()) {
	    struct addrinfo bhints = hints, *b = 0;
	    bhints.ai_family = a->ai_family;
	    if(getaddrinfo(params.bindhost.c_str(), 0, &bhints, &b)) continue;
	    int br = ::bind(fd, b->ai_addr, b->ai_addrlen);
	    freeaddrinfo(b);
	    if(br) {
		reason = strerror(errno);
		continue;
	    }
	}

	if(!::connect(fd, a->ai_addr, a->ai_addrlen)) return;

	if(errno == EINPROGRESS) {
	    int err = 0;
	    socklen_t len = sizeof(err);

	    deadline = time(0) + CONNECT_WAIT;

	    try {
		waitfor(fd, POLLOUT);
	    } catch(const failure &f) {
		if(f.permanent) throw;
		reason = f.text;
		continue;
	    }

	    if(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) && !err) return;
	    reason = strerror(err ? err : errno);
	} else {
	    reason = strerror(errno);
	}
    }

    conn.reset();
    throw failure(host + ": " + reason, false, true);
}

void session::connecttoproxy(const string &host, int port) {
    string target = (host.find(':') == string::npos ? host : "[" + host + "]") + ":" + std::to_string(port);
    string answer = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n";

    connect(params.proxyhost, params.proxyport);
    deadline = time(0) + LOGIN_WAIT;

    if(!params.proxyuser.empty())
	answer += "Proxy-Authorization: Basic " + base64encode(params.proxyuser + ":" + params.proxypass) + "\r\n";

    send(answer + "\r\n");
    answer = "";

    /* byte by byte, what follows is no longer from the proxy */
    while(answer.size() < 16384 && (answer.size() < 4 || answer.compare(answer.size()-4, 4, "\r\n\r\n"))) {
	char c;
	int r = conn->read(&c, 1);
	if(r == -2) waitfor(conn->fd, POLLIN); else
	if(r != 1) throw failure("the proxy closed the connection", false, true); else
	    answer += c;
    }

    if(answer.compare(0, 5, "HTTP/") || answer.find(" 200") != answer.find(' '))
	throw failure("proxy: " + answer.substr(0, answer.find('\r')), false, true);
}

void session::starttls(const candidate &c) {
    vector<string> names(1, params.domain);
    string reason;
    int r;

    conn->tls.reset(new tlsconn);
    if(!conn->tls->start(conn->fd, params.domain, c.direct)) throw failure(conn->tls->error());

    while((r = conn->tls->handshake()) != tlsconn::tlsOk) {
	if(r == tlsconn::tlsError) throw failure(conn->tls->error(), false, true);
	waitfor((tlsconn::result) r);
    }

    /* A name from DNS proves nothing, anybody may have sent it. The one that
     * the user has entered is as good as the domain. */
    if(c.bygivenname) names.push_back(c.host);

    if(!conn->tls->verify(names, reason)) {
	string print = conn->tls->fingerprint();

	if(params.pin.empty() || print != params.pin) {
	    rejected = print;
	    throw failure("certificate not trusted: " + reason, true, true);
	}

	debug("accepted the known certificate");
    }

    secure = true;
}

// -- the stream

void session::send(const string &data) {
    if(!conn->write(data.data(), data.size())) throw failure("connection lost", false, true);

    while(conn->wantwrite()) {
	waitfor(conn->fd, POLLOUT);
	if(!conn->flush()) throw failure("connection lost", false, true);
    }
}

void session::receive() {
    char buf[8192];
    int r;

    while((r = conn->read(buf, sizeof(buf))) == -2) waitfor(conn->fd, POLLIN);
    if(r <= 0) throw failure("the server closed the connection", false, true);

    inbuf.append(buf, r);
    if(inbuf.size() > MAX_STANZA) throw failure("the server sends too much");
}

/* The parser gets the data up to the next ">" at a time. This way nothing is
 * read ahead, and what doesn't belong here stays in inbuf. */
element session::next() {
    size_t fed = 0;

    while(parser->ready.empty()) {
	string::size_type pos;

	if(parser->closed) throw failure("the server closed the stream", false, true);

	while((pos = inbuf.find('>')) == string::npos) receive();
	if((fed += pos) > MAX_STANZA) throw failure("the server sends too much");
	if(!parser->feed(inbuf.substr(0, pos+1))) throw failure("the server doesn't speak XMPP", false, true);
	inbuf.erase(0, pos+1);
    }

    element e = parser->ready.front();
    parser->ready.erase(parser->ready.begin());

    if(e.name == "error" && e.ns == NS_STREAM) {
	string what = "unknown";
	for(size_t i = 0; i < e.children.size(); i++)
	    if(e.children[i].ns == NS_STREAMS) {
		if(e.children[i].name != "text") what = e.children[i].name;
	    }
	if(const element *t = e.child("text")) what += ", " + t->text;
	throw failure("server error: " + what, e.child("host-unknown"), !e.child("host-unknown"));
    }

    return e;
}

/* send an iq and wait for the answer to it, ignoring everything else */
element session::query(const string &data) {
    static std::atomic<unsigned> counter(0);
    string id = "login" + std::to_string(++counter);

    send("<iq id='" + id + "' " + data + "</iq>");

    for(;;) {
	element e = next();
	if(e.name == "iq" && e.attr("id") == id) return e;
    }
}

void session::openstream() {
    parser.reset(new streamparser);
    features = element();

    send("<?xml version='1.0'?><stream:stream to=" + quoted(params.domain) +
	" xmlns='" NS_CLIENT "' xmlns:stream='" NS_STREAM "' version='1.0'>");

    while(!parser->opened()) {
	string::size_type pos;
	while((pos = inbuf.find('>')) == string::npos) receive();
	if(!parser->feed(inbuf.substr(0, pos+1))) throw failure("the server doesn't speak XMPP", false, true);
	inbuf.erase(0, pos+1);
    }

    streamid = parser->root.attr("id");

    /* servers from before XMPP 1.0 don't send any */
    if(!parser->root.attr("version").empty()) {
	do features = next(); while(features.name != "features" || features.ns != NS_STREAM);
    }
}

string session::iqerror(const element &e) const {
    const element *err = e.child("error");
    if(!err) return "refused";

    if(const element *t = err->child("text")) if(!t->text.empty()) return t->text;

    for(size_t i = 0; i < err->children.size(); i++)
	if(err->children[i].ns == NS_STANZAS) return err->children[i].name;

    return err->text.empty() ? "error " + err->attr("code") : err->text;
}

// -- logging in

void session::login(const candidate &c) {
    if(!params.proxyhost.empty()) connecttoproxy(c.host, c.port);
	else connect(c.host, c.port);

    deadline = time(0) + LOGIN_WAIT;
    secure = false;
    inbuf = "";

    if(c.direct) starttls(c);
    openstream();

    if(!secure && features.child("starttls", NS_TLS)) {
	send("<starttls xmlns='" NS_TLS "'/>");
	element e = next();
	if(e.name != "proceed" || e.ns != NS_TLS) throw failure("the server refused encryption", false, true);

	/* anything here was slipped in by somebody in between */
	if(!inbuf.empty()) throw failure("unexpected data before encryption", false, true);

	starttls(c);
	openstream();
    }

    if(!secure && !params.allowplaintext)
	throw failure("the server offers no encryption", true, true);

    if(params.registration) {
	registeraccount();
	return;
    }

    const element *m = features.child("mechanisms", NS_SASL);

    if(m) {
	sasl();
	openstream();
	bind();
    } else {
	oldlogin();
    }
}

void session::sasl() {
    const element &m = *features.child("mechanisms", NS_SASL);
    std::vector<string> offered;

    for(size_t i = 0; i < m.children.size(); i++)
	if(m.children[i].name == "mechanism") offered.push_back(m.children[i].text);

    auto has = [&offered](const char *name) { return std::find(offered.begin(), offered.end(), name) != offered.end(); };

    if(has("SCRAM-SHA-512")) scram(hashSHA512, "SCRAM-SHA-512"); else
    if(has("SCRAM-SHA-256")) scram(hashSHA256, "SCRAM-SHA-256"); else
    if(has("SCRAM-SHA-1")) scram(hashSHA1, "SCRAM-SHA-1"); else
    if(has("PLAIN") && secure) plain(); else
    if(has("PLAIN")) throw failure("the server wants the password without encryption", true); else {
	string lst;
	for(size_t i = 0; i < offered.size(); i++) lst += " " + offered[i];
	throw failure("no common way to log in, the server has:" + lst, true);
    }
}

void session::saslfailure(const element &e) {
    string what = "refused";
    const element *text = e.child("text");

    for(size_t i = 0; i < e.children.size(); i++)
	if(e.children[i].name != "text") what = e.children[i].name;

    bool temporary = what == "temporary-auth-failure";

    if(what == "not-authorized") what = "wrong user name or password"; else
    if(text && !text->text.empty()) what += " (" + text->text + ")";
    throw failure("login failed: " + what, !temporary);
}

element session::sendauth(const string &data) {
    send(data);

    for(;;) {
	element e = next();
	if(e.ns != NS_SASL) continue;
	if(e.name == "failure") saslfailure(e);
	return e;
    }
}

void session::plain() {
    debug("logging in with PLAIN");

    element e = sendauth("<auth xmlns='" NS_SASL "' mechanism='PLAIN'>" +
	base64encode(string(1, 0) + params.user + string(1, 0) + params.password) + "</auth>");

    if(e.name != "success") throw failure("login failed: unexpected answer");
}

static map<char, string> scramfields(const string &text) {
    map<char, string> r;
    size_t pos = 0;

    while(pos < text.size()) {
	size_t end = std::min(text.find(',', pos), text.size());
	if(end-pos >= 2 && text[pos+1] == '=') r[text[pos]] = text.substr(pos+2, end-pos-2);
	pos = end+1;
    }

    return r;
}

/* RFC 5802. The password is never sent, and the server has to prove that it
 * knows it, too. */
void session::scram(hashtype type, const string &name) {
    string user, nonce = base64encode(randombytes(24)), text;

    debug("logging in with " + name);

    for(size_t i = 0; i < params.user.size(); i++) {
	if(params.user[i] == ',') user += "=2C"; else
	if(params.user[i] == '=') user += "=3D"; else
	    user += params.user[i];
    }

    if(nonce.empty()) throw failure("no random numbers");

    string first = "n=" + user + ",r=" + nonce;

    element e = sendauth("<auth xmlns='" NS_SASL "' mechanism='" + name + "'>" + base64encode("n,," + first) + "</auth>");
    if(e.name != "challenge" || !base64decode(e.text, text)) throw failure("login failed: unexpected answer");

    map<char, string> f = scramfields(text);
    string salt;
    long iterations = strtol(f['i'].c_str(), 0, 10);

    if(f.count('m') || f['r'].size() <= nonce.size() || f['r'].compare(0, nonce.size(), nonce)
    || !base64decode(f['s'], salt) || salt.empty() || iterations < 1 || iterations > MAX_ITERATIONS)
	throw failure("login failed: wrong challenge");

    /* without encryption a low count would help an attacker to guess */
    if(!secure && iterations < MIN_ITERATIONS) throw failure("login failed: the challenge is too weak", true);

    string last = "c=biws,r=" + f['r'], message = first + "," + text + "," + last;
    string salted = hashpbkdf2(type, params.password, salt, iterations);
    string clientkey = hashhmac(type, salted, "Client Key");
    string proof = hashhmac(type, hashdata(type, clientkey), message);

    for(size_t i = 0; i < proof.size(); i++) proof[i] ^= clientkey[i];

    string expected = hashhmac(type, hashhmac(type, salted, "Server Key"), message), signature;

    e = sendauth("<response xmlns='" NS_SASL "'>" + base64encode(last + ",p=" + base64encode(proof)) + "</response>");
    if(!base64decode(e.text, text)) text = "";
    f = scramfields(text);

    unsigned char diff = 1;
    if(base64decode(f['v'], signature) && signature.size() == expected.size()) {
	diff = 0;
	for(size_t i = 0; i < expected.size(); i++) diff |= signature[i] ^ expected[i];
    }

    if(diff) throw failure("login failed: the server could not prove its identity", true);

    /* it may come separately */
    if(e.name == "challenge") e = sendauth("<response xmlns='" NS_SASL "'/>");
    if(e.name != "success") throw failure("login failed: unexpected answer");
}

void session::bind() {
    string begin = "type='set'><bind xmlns='" NS_BIND "'>";
    element e;

    if(!features.child("bind", NS_BIND)) throw failure("the server doesn't allow a session", false, true);

    e = query(begin + "<resource>" + escape(params.resource) + "</resource></bind>");

    /* let the server choose */
    if(e.attr("type") != "result") e = query(begin + "</bind>");
    if(e.attr("type") != "result") throw failure("login failed: " + iqerror(e));

    if(const element *b = e.child("bind", NS_BIND))
	if(const element *j = b->child("jid")) conn->jid = j->text;

    /* only old servers insist on this */
    const element *session = features.child("session", NS_SESSION);
    if(session && !session->child("optional")) {
	e = query("type='set'><session xmlns='" NS_SESSION "'/>");
	if(e.attr("type") != "result") throw failure("login failed: " + iqerror(e));
    }
}

/* XEP-0078, for servers from before XMPP 1.0 */
void session::oldlogin() {
    string begin = "<query xmlns='" NS_IQAUTH "'><username>" + escape(params.user) + "</username>", secret;

    debug("logging in the old way");

    element e = query("type='get' to=" + quoted(params.domain) + ">" + begin + "</query>");
    const element *q = e.child("query", NS_IQAUTH);

    if(e.attr("type") != "result" || !q) throw failure("the server offers no way to log in", true);

    if(q->child("digest") && !streamid.empty()) {
	secret = "<digest>" + tohex(hashdata(hashSHA1, streamid + params.password)) + "</digest>";
    } else if(q->child("password") && secure) {
	secret = "<password>" + escape(params.password) + "</password>";
    } else {
	throw failure("the server wants the password without encryption", true);
    }

    e = query("type='set' to=" + quoted(params.domain) + ">" + begin + "<resource>" + escape(params.resource) +
	"</resource>" + secret + "</query>");

    if(e.attr("type") != "result") throw failure("login failed: " + iqerror(e), true);
    conn->jid = params.user + "@" + params.domain + "/" + params.resource;
}

/* XEP-0077 */
void session::registeraccount() {
    element e = query("type='get' to=" + quoted(params.domain) + "><query xmlns='" NS_IQREGISTER "'/>");
    const element *q = e.child("query", NS_IQREGISTER);

    if(e.attr("type") != "result" || !q)
	throw failure("the server doesn't allow to register from here: " + iqerror(e), true);

    if(!q->child("username") || !q->child("password")) {
	const element *i = q->child("instructions");
	throw failure("this server only registers in another way" + (i ? ": " + i->text : string()), true);
    }

    e = query("type='set' to=" + quoted(params.domain) + "><query xmlns='" NS_IQREGISTER "'><username>" +
	escape(params.user) + "</username><password>" + escape(params.password) + "</password></query>");

    if(e.attr("type") != "result")
	throw failure(e.child("error") && e.child("error")->child("conflict") ?
	    "this name is already taken" : iqerror(e), true);
}

std::unique_ptr<xmppconn> session::run() {
    vector<candidate> lst = getcandidates();
    failure last("no server found");

    for(vector<candidate>::const_iterator i = lst.begin(); i != lst.end(); ++i) {
	try {
	    debug("trying " + i->host + ":" + std::to_string(i->port) + (i->direct ? " with TLS" : ""));
	    login(*i);
	    debug(secure ? "the connection is encrypted" : "the connection is NOT encrypted");
	    conn->leftover = inbuf;
	    return std::move(conn);

	} catch(const failure &f) {
	    conn.reset();
	    if(s->cancelled || !f.nextserver) throw;

	    /* what is wrong for good tells more than a timeout */
	    if(!last.permanent) last = f;
	    debug(f.text);
	}
    }

    throw last;
}

// ----------------------------------------------------------------------------

xmpplogin::xmpplogin() {
}

xmpplogin::~xmpplogin() {
    cancel();
}

static void work(std::shared_ptr<xmpplogin::shared> s, xmppparams params) {
    xmppresult r;
    session x(s, params);

    try {
	r.conn = x.run();
    } catch(const failure &f) {
	r.error = f.text;
	r.permanent = f.permanent;
	if(f.permanent) r.rejected = x.rejected;
    } catch(const std::exception &e) {
	r.error = e.what();
    }

    std::lock_guard<std::mutex> guard(s->lock);
    s->result = std::move(r);
    s->done = true;
    s->wakeup();
}

/* The thread is on its own. It may hang in a name lookup for long, nobody has
 * to wait for that, because all that it touches is kept by the pointer. */
bool xmpplogin::start(const xmppparams &params) {
    sigset_t all, old;

    cancel();

    std::shared_ptr<shared> n(new shared);
    if(pipe(n->notify)) return false;

    for(int i = 0; i < 2; i++) {
	fcntl(n->notify[i], F_SETFL, fcntl(n->notify[i], F_GETFL) | O_NONBLOCK);
	fcntl(n->notify[i], F_SETFD, FD_CLOEXEC);
    }

    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);

    try {
	std::thread(work, n, params).detach();
	s = n;
    } catch(const std::exception &) { }

    pthread_sigmask(SIG_SETMASK, &old, 0);
    return (bool) s;
}

void xmpplogin::cancel() {
    if(s) s->cancelled = true;
    s.reset();
}

int xmpplogin::getfd() const {
    return s ? s->notify[0] : -1;
}

bool xmpplogin::getresult(xmppresult &r) {
    char buf[64];

    if(!s) return false;
    while(::read(s->notify[0], buf, sizeof(buf)) > 0);

    std::lock_guard<std::mutex> guard(s->lock);
    if(!s->done) return false;
    r = std::move(s->result);
    s->done = false;
    return true;
}

vector<string> xmpplogin::getlog() {
    vector<string> r;

    if(s) {
	std::lock_guard<std::mutex> guard(s->lock);
	r.swap(s->log);
    }

    return r;
}

#endif
