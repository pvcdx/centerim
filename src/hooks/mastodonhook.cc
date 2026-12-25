/*
*
* centerim Mastodon protocol handling class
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

#include "mastodonhook.h"

#ifdef BUILD_MASTODON

#include "eventmanager.h"
#include "icqcontacts.h"
#include "icqface.h"

#define HOME                    "#home"
#define PERIOD_HOME             60
#define PERIOD_NOTIFICATIONS    30
#define MAX_POSTS               1000    /* that can be referred to by number */
#define MAX_TRIES               5
#define RETRY_DELAY             10

/* the code is shown to the user, there is no page to return to */
#define REDIRECT        "urn:ietf:wg:oauth:2.0:oob"
#define SCOPES          "read write:statuses write:favourites"

mastodonhook mdhook;

mastodonhook::mastodonhook(): nethook(mastodon),
    timer_home(0), timer_notifications(0), timer_send(0),
    sending(false), askinghome(false), askingnotifications(false),
    errors(0), firstpost(1)
{
    fcapabs.insert(hookcapab::ssl);
    fcapabs.insert(hookcapab::optionalpassword);
    fcapabs.insert(hookcapab::nopassword);
    fcapabs.insert(hookcapab::conferencing);
}

mastodonhook::~mastodonhook() {
}

vector<accountparam> mastodonhook::getaccountparams() const {
    vector<accountparam> r;
    r.push_back(accountparam("code", _("Login code")));
    r.push_back(accountparam("token", _("Access token (instead of the code)"), true));
    return r;
}

// -- requests ----------------------------------------------------------------

void mastodonhook::setbase() {
    icqconf::imaccount acc = conf->getourid(proto);
    string server = acc.server;
    string::size_type pos = acc.nickname.rfind('@');
    bool ssl = acc.additional["ssl"] != "0", fromname = false;

    /* "me@example.org" says it all */
    if(pos != string::npos && pos && (server.empty() || server == icqconf::defservers[mastodon].server)) {
	server = acc.nickname.substr(pos+1);
	fromname = true;
    }

    baseurl = (string) (ssl ? "https://" : "http://") + server;
    if(!fromname && acc.port && acc.port != (ssl ? 443 : 80)) baseurl += ":" + i2str(acc.port);
}

void mastodonhook::call(const string &method, const string &path, const httpparams &params,
answer done, const string &idempotency) {
    httprequest r(method, baseurl + path);

    if(method == "GET") {
	for(httpparams::const_iterator i = params.begin(); i != params.end(); ++i)
	    r.url += (i == params.begin() ? "?" : "&") + httpqueue::escape(i->first) + "=" + httpqueue::escape(i->second);
    } else {
	r.setform(params);
    }

    if(!token.empty()) r.headers.push_back("Authorization: Bearer " + token);
    if(!idempotency.empty()) r.headers.push_back("Idempotency-Key: " + idempotency);
    if(done) r.done = [done](const httpresponse &resp) { done(resp, jparse(resp.body)); };

    http.submit(r);
}

string mastodonhook::failure(const httpresponse &r, const json &j) {
    string text = jstr(j, {"error_description"});
    if(text.empty()) text = jstr(j, {"error"});
    return text.empty() ? r.describe() : text;
}

// -- what is remembered between the sessions ---------------------------------

string mastodonhook::statefile() const {
    return conf->getconfigfname("mastodon-state");
}

void mastodonhook::loadstate() {
    ifstream f(statefile().c_str());
    stringstream buf;

    lasthome = lastnotification = "";
    posts.clear();
    threads.clear();
    firstpost = 1;

    if(!f.is_open()) return;
    buf << f.rdbuf();
    json j = jparse(buf.str());

    if(jstr(j, {"account"}) != baseurl + " " + userid) return;

    lasthome = jstr(j, {"home"});
    lastnotification = jstr(j, {"notification"});
    firstpost = jint(j, {"firstpost"}, 1);

    const json &jp = jget(j, {"posts"});
    if(jp.is_array())
    for(json::const_iterator i = jp.begin(); i != jp.end(); ++i)
	posts.push_back(i->is_string() ? i->get<string>() : "");

    const json &jt = jget(j, {"threads"});
    if(jt.is_object())
    for(json::const_iterator i = jt.begin(); i != jt.end(); ++i)
	if(i->is_string()) threads[i.key()] = i->get<string>();
}

void mastodonhook::savestate() {
    json j;

    j["account"] = baseurl + " " + userid;
    j["home"] = lasthome;
    j["notification"] = lastnotification;
    j["firstpost"] = firstpost;
    j["posts"] = posts;
    j["threads"] = threads;

    string fname = statefile(), tname = fname + ".tmp";
    ofstream f(tname.c_str());

    if(f.is_open()) {
	f << jdump(j);
	f.close();
	if(f.good()) ::rename(tname.c_str(), fname.c_str());
    }
}

// -- logging in --------------------------------------------------------------

void mastodonhook::connect() {
    icqconf::imaccount acc = conf->getourid(proto);

    log(logConnecting);

    http.cancelall();
    fonline = true;
    flogged = sending = askinghome = askingnotifications = false;
    errors = 0;
    setbase();

    token = acc.additional["token"];
    clientid = acc.additional["clientid"];
    clientsecret = acc.additional["clientsecret"];

    /* a token belongs to the server that it was made for */
    if(!token.empty() && !acc.additional["tokenfor"].empty() && acc.additional["tokenfor"] != baseurl)
	token = "";

    if(!token.empty()) {
	verify();
    } else if(!acc.additional["code"].empty() && acc.additional["clientfor"] == baseurl) {
	gettoken(acc.additional["code"]);
    } else {
	registerapp();
    }
}

void mastodonhook::registerapp() {
    httpparams p;
    p.push_back(make_pair("client_name", "CenterIM"));
    p.push_back(make_pair("redirect_uris", REDIRECT));
    p.push_back(make_pair("scopes", SCOPES));

    call("POST", "/api/v1/apps", p, [this](const httpresponse &r, const json &j) {
	string id = jstr(j, {"client_id"}), secret = jstr(j, {"client_secret"});

	if(!r.ok() || id.empty()) {
	    failed(r, j);
	    return;
	}

	setparam("clientid", id);
	setparam("clientsecret", secret);
	setparam("clientfor", baseurl);
	setparam("code", "");

	string url = baseurl + "/oauth/authorize?response_type=code&client_id=" + httpqueue::escape(id) +
	    "&redirect_uri=" + httpqueue::escape(REDIRECT) + "&scope=" + httpqueue::escape(SCOPES);

	obtain(HOME, _("Home timeline"));
	notify(HOME, string(_("To log in, open this address in a web browser and allow the access. Then enter the code you get as the \"Login code\" in the account manager.")) + "\n\n" + url);
	refused(_("a login code is needed, see the message in the home timeline"));
    });
}

void mastodonhook::gettoken(const string &code) {
    httpparams p;
    p.push_back(make_pair("grant_type", "authorization_code"));
    p.push_back(make_pair("code", code));
    p.push_back(make_pair("client_id", getparam("clientid")));
    p.push_back(make_pair("client_secret", getparam("clientsecret")));
    p.push_back(make_pair("redirect_uri", REDIRECT));

    call("POST", "/oauth/token", p, [this](const httpresponse &r, const json &j) {
	token = jstr(j, {"access_token"});

	if(r.ok() && !token.empty()) {
	    setparam("token", token);
	    setparam("tokenfor", baseurl);
	    setparam("code", "");
	    verify();

	} else if(r.code >= 400 && r.code < 500 && r.code != 429) {
	    /* every code works only once */
	    logline(string(_("the login code was not accepted: ")) + failure(r, j));
	    setparam("code", "");
	    registerapp();

	} else {
	    failed(r, j);
	}
    });
}

void mastodonhook::verify() {
    call("GET", "/api/v1/accounts/verify_credentials", httpparams(), [this](const httpresponse &r, const json &j) {
	if(r.code == 401 || r.code == 403) {
	    logline(string(_("the access is no longer valid: ")) + failure(r, j));
	    setparam("token", "");
	    token = "";
	    registerapp();
	    return;
	}

	userid = jstr(j, {"id"});

	if(!r.ok() || userid.empty()) {
	    failed(r, j);
	    return;
	}

	acct = jstr(j, {"acct"});
	setparam("tokenfor", baseurl);
	loadstate();
	loggedin();

	if(homewanted()) {
	    obtain(HOME, _("Home timeline"));
	    setcontactstatus(HOME, available);
	}

	/* there is no presence, all that counts is that they can be written to */
	for(int i = 0; i < clist.count; i++) {
	    icqcontact *c = (icqcontact *) clist.at(i);
	    if(c->getdesc().pname == proto && !ischannel(c)) c->setstatus(available, false);
	}

	timer_home = timer_notifications = timer_send = 0;
	http.post([this]() { exectimers(); });
    });
}

void mastodonhook::failed(const httpresponse &r, const json &j) {
    string text = string(_("login failed: ")) + failure(r, j);

    if(r.code == 404) refused(_("there is no Mastodon server at this address")); else
    if(r.code >= 400 && r.code < 500 && r.code != 429) refused(text); else
	lost(text);
}

void mastodonhook::cutoff() {
    if(flogged) savestate();
    sending = askinghome = askingnotifications = false;
}

// -- receiving ---------------------------------------------------------------

bool mastodonhook::homewanted() const {
    return getparam("home") != "0";
}

void mastodonhook::exectimers() {
    nethook::exectimers();

    if(!logged()) return;

    if(!askingnotifications && timer_current-timer_notifications >= PERIOD_NOTIFICATIONS) getnotifications();
    if(!askinghome && homewanted() && timer_current-timer_home >= PERIOD_HOME) gethome();
    if(!sending && !outbox.empty() && timer_current >= timer_send) deliver();
}

void mastodonhook::gethome() {
    httpparams p;
    p.push_back(make_pair("limit", lasthome.empty() ? "20" : "40"));
    if(!lasthome.empty()) p.push_back(make_pair("since_id", lasthome));

    timer_home = timer_current;
    askinghome = true;

    call("GET", "/api/v1/timelines/home", p, [this](const httpresponse &r, const json &j) {
	askinghome = false;

	if(!r.ok() || !j.is_array()) {
	    timer_home = timer_current + r.retryafter;
	    if(r.code == 401) lost(failure(r, j)); else
	    if(++errors > 5) lost(string(_("connection lost: ")) + failure(r, j));
	    return;
	}

	errors = 0;

	if(!lasthome.empty() && j.size() >= 40)
	    logline(_("some older posts were skipped"));

	/* the newest one comes first */
	for(json::const_reverse_iterator i = j.rbegin(); i != j.rend(); ++i) {
	    string id = jstr(*i, {"id"});
	    if(id.empty()) continue;
	    lasthome = id;
	    if(sentids.count(id)) continue;

	    received(HOME, "[" + std::to_string(number(jstr(*i, {"reblog", "id"}).empty() ? id : jstr(*i, {"reblog", "id"}))) + "] " +
		authorof(jget(*i, {"account"})) + (jget(*i, {"reblog"}).is_object() ? string(" ") + _("boosted") + " " +
		authorof(jget(*i, {"reblog", "account"})) : "") + ":\n" +
		describe(jget(*i, {"reblog"}).is_object() ? jget(*i, {"reblog"}) : *i));
	}

	if(!j.empty()) savestate();
    });
}

void mastodonhook::getnotifications() {
    httpparams p;
    bool first = lastnotification.empty();

    if(first) {
	/* only find out where to begin */
	p.push_back(make_pair("limit", "1"));
    } else {
	/* page forward, no message may be skipped */
	p.push_back(make_pair("limit", "40"));
	p.push_back(make_pair("min_id", lastnotification));
    }

    timer_notifications = timer_current;
    askingnotifications = true;

    call("GET", "/api/v1/notifications", p, [this, first](const httpresponse &r, const json &j) {
	askingnotifications = false;

	if(!r.ok() || !j.is_array()) {
	    timer_notifications = timer_current + r.retryafter;
	    if(r.code == 401) lost(failure(r, j)); else
	    if(++errors > 5) lost(string(_("connection lost: ")) + failure(r, j));
	    return;
	}

	errors = 0;

	if(first) {
	    lastnotification = j.empty() ? "0" : jstr(j[0], {"id"});
	} else {
	    for(json::const_reverse_iterator i = j.rbegin(); i != j.rend(); ++i) {
		gotnotification(*i);
		if(!jstr(*i, {"id"}).empty()) lastnotification = jstr(*i, {"id"});
	    }

	    if(j.size() >= 40) timer_notifications = 0;
	}

	savestate();
    });
}

void mastodonhook::gotnotification(const json &j) {
    string type = jstr(j, {"type"}), who = fullacct(jstr(j, {"account", "acct"}));
    string name = jstr(j, {"account", "display_name"});
    const json &status = jget(j, {"status"});

    if(who.empty()) return;

    if(type == "mention") {
	string id = jstr(status, {"id"}), text = describe(status);
	string me = "@" + acct;

	obtain(who, name.empty() ? who : name);
	setcontactstatus(who, available);

	if(jstr(status, {"visibility"}) == "direct") {
	    if(text.substr(0, me.size()+1) == me + " ") text.erase(0, me.size()+1);
	    threads[who] = id;
	} else {
	    text = "[" + std::to_string(number(id)) + "] " + _("mentioned you in public:") + "\n" + text;
	}

	received(who, text);

    } else if(type == "follow") {
	logline(fromutf(authorof(jget(j, {"account"}))) + " " + _("follows you now"));

    } else if(type == "follow_request") {
	logline(fromutf(authorof(jget(j, {"account"}))) + " " + _("wants to follow you"));

    } else if(type == "favourite" || type == "reblog") {
	string text = plaintext(jstr(status, {"content"}));
	string::size_type pos = text.find('\n');
	logline(fromutf(authorof(jget(j, {"account"})) + " " +
	    (type == "reblog" ? _("boosted your post") : _("likes your post")) + ": " + text.substr(0, pos)));
    }
}

/* The number that stands for the post in the commands. */
int mastodonhook::number(const string &id) {
    for(int i = posts.size()-1; i >= 0; i--)
	if(posts[i] == id) return firstpost+i;

    posts.push_back(id);

    while(posts.size() > MAX_POSTS) {
	posts.pop_front();
	firstpost++;
    }

    return firstpost+posts.size()-1;
}

string mastodonhook::postid(int number) const {
    int i = number-firstpost;
    return i >= 0 && i < (int) posts.size() ? posts[i] : "";
}

/* the server leaves its own name out */
string mastodonhook::fullacct(const string &a) const {
    if(a.empty() || a.find('@') != string::npos) return a;
    string host = baseurl.substr(baseurl.find("//")+2);
    return a + "@" + host;
}

string mastodonhook::authorof(const json &account) const {
    string name = jstr(account, {"display_name"}), a = jstr(account, {"acct"});
    return name.empty() ? "@" + a : name + " (@" + a + ")";
}

string mastodonhook::describe(const json &status) const {
    string r = plaintext(jstr(status, {"content"})), warning = jstr(status, {"spoiler_text"});
    const json &media = jget(status, {"media_attachments"}), &poll = jget(status, {"poll", "options"});
    json::const_iterator i;

    if(!warning.empty()) r = "[" + warning + "]\n" + r;

    if(poll.is_array())
    for(i = poll.begin(); i != poll.end(); ++i)
	r += "\n( ) " + jstr(*i, {"title"});

    if(media.is_array())
    for(i = media.begin(); i != media.end(); ++i) {
	string text = jstr(*i, {"description"});
	r += "\n[" + jstr(*i, {"type"}) + "] " + (text.empty() ? "" : text + " ") + jstr(*i, {"url"});
    }

    string url = jstr(status, {"url"});
    if(!url.empty() && jstr(status, {"visibility"}) != "direct") r += "\n" + url;
    return r;
}

string mastodonhook::plaintext(const string &html) {
    string r;
    string::size_type i = 0, end;

    while(i < html.size()) {
	if(html[i] == '<') {
	    if((end = html.find('>', i)) == string::npos) break;
	    string tag = lo(html.substr(i+1, end-i-1));

	    if(tag.substr(0, 2) == "br") r += "\n"; else
	    if(tag == "/p" || tag == "/blockquote" || tag == "/pre") r += "\n\n"; else
	    if(tag == "/li") r += "\n"; else
	    if(tag.substr(0, 2) == "li") r += "- ";
	    i = end+1;

	} else if(html[i] == '&' && (end = html.find(';', i)) != string::npos && end-i < 10) {
	    string e = html.substr(i+1, end-i-1);
	    long c = -1;

	    if(e == "amp") c = '&'; else
	    if(e == "lt") c = '<'; else
	    if(e == "gt") c = '>'; else
	    if(e == "quot") c = '"'; else
	    if(e == "apos") c = '\''; else
	    if(e == "nbsp") c = ' '; else
	    if(e[0] == '#') c = e[1] == 'x' || e[1] == 'X' ? strtol(e.c_str()+2, 0, 16) : strtol(e.c_str()+1, 0, 10);

	    if(c <= 0 || c > 0x10FFFF) {
		r += html[i++];
		continue;
	    }

	    if(c < 0x80) r += (char) c;
	    else if(c < 0x800) { r += (char) (0xC0 | c >> 6); r += (char) (0x80 | (c & 63)); }
	    else if(c < 0x10000) { r += (char) (0xE0 | c >> 12); r += (char) (0x80 | (c >> 6 & 63)); r += (char) (0x80 | (c & 63)); }
	    else { r += (char) (0xF0 | c >> 18); r += (char) (0x80 | (c >> 12 & 63)); r += (char) (0x80 | (c >> 6 & 63)); r += (char) (0x80 | (c & 63)); }

	    i = end+1;

	} else {
	    r += html[i++];
	}
    }

    while(!r.empty() && r[r.size()-1] == '\n') r.erase(r.size()-1);
    return r;
}

// -- sending -----------------------------------------------------------------

/* Returns false if the text isn't a command that can be carried out. Nothing
 * that begins with a slash is ever posted, a typo must not go public. */
bool mastodonhook::command(const string &contact, const string &text, outgoing &o) {
    stringstream s(text);
    string name, id, rest;
    int n = 0;

    s >> name >> n;
    getline(s, rest, '\0');
    rest = leadcut(rest);
    id = postid(n);

    if(name != "/reply" && name != "/boost" && name != "/fav") {
	notifylater(contact, _("Unknown command, nothing was posted. There are /reply <number> <text>, /boost <number> and /fav <number>."));
	return false;
    }

    if(id.empty() || (name == "/reply" && rest.empty())) {
	notifylater(contact, _("Nothing was posted: the number of a post is needed, as shown in the brackets, and a text for /reply."));
	return false;
    }

    if(name == "/reply") {
	o.path = "/api/v1/statuses";
	o.params.push_back(make_pair("status", rest));
	o.params.push_back(make_pair("in_reply_to_id", id));
	o.parent = id;
    } else {
	o.path = "/api/v1/statuses/" + httpqueue::escape(id) + (name == "/boost" ? "/reblog" : "/favourite");
    }

    return true;
}

bool mastodonhook::send(const imevent &ev) {
    static unsigned long counter = 0;
    string id = nicktoid(ev.getcontact().nickname), text;
    outgoing o;

    if(!logged() || (ev.gettype() != imevent::message && ev.gettype() != imevent::url)) return false;

    text = trailcut(toutf(ev.gettext()));
    if(text.empty()) return true;

    o.contact = id;
    o.text = text;
    o.key = "centerim-" + i2str(time(0)) + "-" + i2str(getpid()) + "-" + i2str(++counter);
    o.tries = 0;
    o.direct = false;

    if(text[0] == '/') {
	if(!command(id, text, o)) return true;

    } else if(id[0] == '#') {
	o.path = "/api/v1/statuses";
	o.params.push_back(make_pair("status", text));

    } else {
	string who = "@" + id, host = baseurl.substr(baseurl.find("//")+2);

	/* local people are known by the short name, too */
	if(id.size() > host.size() && id.substr(id.size()-host.size()-1) == "@" + host)
	    who = "@" + id.substr(0, id.size()-host.size()-1);

	o.path = "/api/v1/statuses";
	o.direct = true;
	o.params.push_back(make_pair("status", who + " " + text));
	o.params.push_back(make_pair("visibility", "direct"));
	if(threads.count(id)) o.params.push_back(make_pair("in_reply_to_id", threads[id]));
    }

    o.ev = ev.getevent();
    outbox.push_back(o);
    if(!sending) deliver();
    return true;
}

/* Somebody who is replied to has to be mentioned, or won't hear of it. */
void mastodonhook::prepare() {
    call("GET", "/api/v1/statuses/" + httpqueue::escape(outbox.front().parent), httpparams(),
	[this](const httpresponse &r, const json &j) {
	    if(!r.ok()) {
		finished(r, j);
		return;
	    }

	    outgoing &o = outbox.front();
	    string who = jstr(j, {"account", "acct"}), visibility = jstr(j, {"visibility"});
	    string &status = o.params[0].second;

	    if(jstr(j, {"account", "id"}) != userid && status.find("@" + who) == string::npos)
		status = "@" + who + " " + status;

	    /* never answer in a wider circle than the original */
	    if(!visibility.empty() && visibility != "public")
		o.params.push_back(make_pair("visibility", visibility));

	    o.parent = "";
	    deliver();
	});
}

void mastodonhook::deliver() {
    if(outbox.empty() || !logged()) return;

    sending = true;

    if(!outbox.front().parent.empty()) {
	prepare();
	return;
    }

    call("POST", outbox.front().path, outbox.front().params,
	[this](const httpresponse &r, const json &j) { finished(r, j); }, outbox.front().key);
}

void mastodonhook::finished(const httpresponse &r, const json &j) {
    sending = false;
    if(outbox.empty()) return;
    outgoing &o = outbox.front();

    if((!r.code || r.code == 429 || r.code >= 500) && ++o.tries < MAX_TRIES) {
	timer_send = timer_current + max(r.retryafter, (long) RETRY_DELAY);
	return;
    }

    if(r.ok()) {
	sentids.insert(jstr(j, {"id"}));
	if(o.direct) threads[o.contact] = jstr(j, {"id"});
    } else {
	notify(o.contact, string(_("The message was NOT delivered: ")) + failure(r, j) + "\n\n" + o.text);
    }

    delete o.ev;
    outbox.pop_front();
    deliver();
}

void mastodonhook::postponeall() {
    for(deque<outgoing>::iterator i = outbox.begin(); i != outbox.end(); ++i) {
	em.postpone(*i->ev);
	delete i->ev;
    }

    outbox.clear();
}

// -- the contact list --------------------------------------------------------

void mastodonhook::sendnewuser(const imcontact &ic) {
    if(internal || !logged()) return;

    if(ic.nickname == HOME) {
	setparam("home", "1");
	timer_home = 0;
    } else if(ic.nickname[0] == '#') {
	logline(_("the only channel is #home, the home timeline"));
	setcontactstatus(ic.nickname, offline);
    } else {
	requestinfo(ic);
	setcontactstatus(nicktoid(ic.nickname), available);
    }
}

void mastodonhook::removeuser(const imcontact &ic) {
    if(!internal && ic.nickname == HOME) setparam("home", "0");
}

void mastodonhook::requestinfo(const imcontact &ic) {
    string id = nicktoid(ic.nickname);
    httpparams p;

    if(!logged() || id[0] == '#') return;
    p.push_back(make_pair("acct", id));

    call("GET", "/api/v1/accounts/lookup", p, [this, id](const httpresponse &r, const json &j) {
	icqcontact *c = find(id);

	if(!r.ok()) {
	    logline(fromutf(id) + ": " + failure(r, j));
	    return;
	}

	string name = jstr(j, {"display_name"});

	if(c) rename(id, name);
	    else (c = clist.get(contactroot))->setnick(fromutf(name));

	icqcontact::basicinfo bi = c->getbasicinfo();
	icqcontact::moreinfo mi = c->getmoreinfo();
	bi.fname = fromutf(name);
	mi.homepage = fromutf(jstr(j, {"url"}));
	c->setbasicinfo(bi);
	c->setmoreinfo(mi);
	c->setabout(fromutf(plaintext(jstr(j, {"note"}))));
    });
}

void mastodonhook::lookup(const imsearchparams &params, verticalmenu &dest) {
    httpparams p;
    string path;
    bool members = !params.room.empty();

    searchdest = &dest;
    clearfound();

    if(members) {
	/* the home timeline is made by those we follow */
	path = "/api/v1/accounts/" + httpqueue::escape(userid) + "/following";
	p.push_back(make_pair("limit", "80"));
    } else {
	path = "/api/v1/accounts/search";
	p.push_back(make_pair("q", toutf(params.nick)));
	p.push_back(make_pair("resolve", "true"));
	p.push_back(make_pair("limit", "40"));
    }

    call("GET", path, p, [this, members](const httpresponse &r, const json &j) {
	vector<pair<string, string> > lst;

	if(!r.ok()) logline(failure(r, j)); else
	if(j.is_array())
	for(json::const_iterator i = j.begin(); i != j.end(); ++i) {
	    string id = fullacct(jstr(*i, {"acct"})), name = jstr(*i, {"display_name"});
	    if(!id.empty()) lst.push_back(make_pair(id, name.empty() ? id : name));
	}

	showfound(lst, members);
    });
}

void mastodonhook::ouridchanged(const icqconf::imaccount &ia) {
    icqconf::imaccount acc = ia;

    if(ia.empty()) {
	if(!token.empty()) {
	    /* the account was dropped, give the access back */
	    httpparams p;
	    p.push_back(make_pair("client_id", clientid));
	    p.push_back(make_pair("client_secret", clientsecret));
	    p.push_back(make_pair("token", token));
	    call("POST", "/oauth/revoke", p, answer());
	    token = "";
	}

	unlink(statefile().c_str());

    } else if(!fonline && (!acc.additional["code"].empty() || !acc.additional["token"].empty())
    && manualstatus == offline && conf->getstatus(proto) != offline) {
	/* go on with logging in */
	setstatus(conf->getstatus(proto));
    }
}

#endif
