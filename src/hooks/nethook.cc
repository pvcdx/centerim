/*
*
* common parts of the Matrix, Mastodon, Telegram and Signal hooks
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

#ifdef BUILD_NETPROTO

#include "eventmanager.h"
#include "icqcontacts.h"
#include "icqface.h"
#include "icqmlist.h"
#include "imlogger.h"

#include <errno.h>

/* how long to wait for messages that are being sent when the program exits */
#define SHUTDOWN_WAIT   5

static const json jnull;

const json &jget(const json &j, jsonpath path) {
    const json *p = &j;

    for(jsonpath::const_iterator i = path.begin(); i != path.end(); ++i) {
	if(!p->is_object()) return jnull;
	json::const_iterator f = p->find(*i);
	if(f == p->end()) return jnull;
	p = &*f;
    }

    return *p;
}

string jstr(const json &j, jsonpath path) {
    const json &v = jget(j, path);
    if(v.is_string()) return v.get<string>();
    if(v.is_number_integer()) return v.dump();
    return "";
}

long long jint(const json &j, jsonpath path, long long def) {
    const json &v = jget(j, path);
    if(v.is_number_unsigned() || v.is_number_integer()) return v.get<long long>();
    if(v.is_number_float()) {
	double d = v.get<double>();
	return d > -9e18 && d < 9e18 ? (long long) d : def;
    }
    if(v.is_string()) return strtoll(v.get<string>().c_str(), 0, 10);
    return def;
}

bool jbool(const json &j, jsonpath path, bool def) {
    const json &v = jget(j, path);
    return v.is_boolean() ? v.get<bool>() : def;
}

string jdump(const json &j) {
    return j.dump(-1, ' ', false, json::error_handler_t::replace);
}

json jparse(const string &text) {
    return json::parse(text, nullptr, false);
}

// ----------------------------------------------------------------------------

nethook::nethook(protocolname aproto): abstracthook(aproto),
    fonline(false), flogged(false), ourstatus(available), internal(false)
{
    manualstatus = offline;
}

void nethook::init() {
    manualstatus = conf->getstatus(proto);
}

void nethook::logline(const string &text) const {
    face.log((string) "+ [" + conf->getprotocolname(proto) + "] " + text);
}

string nethook::toutf(const string &text) const {
    string r = siconv(text, conf->getconvertto(proto), "utf-8");
    string::size_type pos;

    while((pos = r.find('\r')) != string::npos) r.erase(pos, 1);
    return r;
}

string nethook::fromutf(const string &text) const {
    string r;

    /* a form feed separates the events in the history file, and the other
     * control characters have no business in a message either */
    for(string::const_iterator i = text.begin(); i != text.end(); ++i) {
	unsigned char c = *i;
	if((c >= ' ' && c != 127) || c == '\n' || c == '\t') r += c;
    }

    return siconv(r, "utf-8", conf->getconvertto(proto));
}

string nethook::idtonick(const string &id) {
    string r;

    for(string::const_iterator i = id.begin(); i != id.end(); ++i) {
	if(*i == '/') r += "%2F"; else
	if(*i == '%') r += "%25"; else
	if((unsigned char) *i >= ' ') r += *i;
    }

    return r;
}

string nethook::nicktoid(const string &nick) {
    string r = nick;
    string::size_type pos;

    while((pos = r.find("%2F")) != string::npos) r.replace(pos, 3, "/");
    while((pos = r.find("%25")) != string::npos) r.replace(pos, 3, "\1");
    while((pos = r.find('\1')) != string::npos) r.replace(pos, 1, "%");
    return r;
}

icqcontact *nethook::find(const string &id) const {
    return clist.get(desc(id));
}

icqcontact *nethook::obtain(const string &id, const string &name) {
    icqcontact *c = find(id);

    if(!c) {
	internalchange guard(*this);
	string n = fromutf(name);

	c = clist.addnew(desc(id), false);

	if(!n.empty()) {
	    c->setnick(n);
	    c->setdispnick(n);
	    c->save();
	}

	face.relaxedupdate();
    }

    return c;
}

void nethook::rename(const string &id, const string &name) {
    icqcontact *c = find(id);
    string n = fromutf(name);

    if(c && !n.empty() && c->getnick() != n) {
	bool own = c->getdispnick() != c->getnick() && c->getdispnick() != c->getdesc().nickname;

	c->setnick(n);
	if(!own) c->setdispnick(n);
	c->save();
	face.relaxedupdate();
    }
}

void nethook::setcontactstatus(const string &id, imstatus st) {
    icqcontact *c = find(id);

    if(c && c->getstatus() != st) {
	if(!ischannel(c)) logger.putonline(c, c->getstatus(), st);
	c->setstatus(st, false);
    }
}

void nethook::alloffline() {
    for(int i = 0; i < clist.count; i++) {
	icqcontact *c = (icqcontact *) clist.at(i);
	if(c->getdesc().pname == proto) c->setstatus(offline, false);
    }
}

void nethook::received(const string &id, const string &text, time_t sent, bool outgoing) {
    immessage m(desc(id), outgoing ? imevent::outgoing : imevent::incoming, fromutf(text), sent);

    internalchange guard(*this);

    if(outgoing) em.record(m);
	else em.store(m);
}

void nethook::notify(const string &id, const string &text) {
    internalchange guard(*this);
    em.store(imnotification(desc(id), fromutf(text)));
}

void nethook::notifylater(const string &id, const string &text) {
    notices.push_back(make_pair(id, text));
    http.start();

    http.post([this]() {
	while(!notices.empty()) {
	    pair<string, string> n = notices.front();
	    notices.pop_front();
	    notify(n.first, n.second);
	}
    });
}

void nethook::clearfound() {
    while(!foundguys.empty()) {
	delete foundguys.back();
	foundguys.pop_back();
    }
}

void nethook::showfound(const vector<pair<string, string> > &lst, bool members) {
    if(!searchdest) return;

    for(vector<pair<string, string> >::const_iterator i = lst.begin(); i != lst.end(); ++i) {
	icqcontact *c = new icqcontact(desc(i->first));
	string label = fromutf(i->second);

	if(!clist.get(c->getdesc())) {
	    c->setnick(label);
	    c->setdispnick(label);
	}

	searchdest->additem(conf->getprotcolor(proto), c,
	    (string) " " + label + (i->first != i->second ? " <" + idtonick(i->first) + ">" : ""));
	foundguys.push_back(c);
    }

    face.findready();
    log(members ? logConfMembers : logSearchFinished, (int) foundguys.size());
    searchdest->redraw();
    searchdest = 0;
}

void nethook::setparam(const string &key, const string &value) {
    icqconf::imaccount acc = conf->getourid(proto);

    if(!acc.empty() && acc.additional[key] != value) {
	acc.additional[key] = value;
	conf->setourid(acc);
	conf->save();
    }
}

string nethook::getparam(const string &key) const {
    icqconf::imaccount acc = conf->getourid(proto);
    return acc.additional[key];
}

// ----------------------------------------------------------------------------

void nethook::loggedin() {
    flogged = true;
    ourstatus = manualstatus == offline ? available : manualstatus;
    logger.putourstatus(proto, offline, ourstatus);
    log(logLogged);
    sendstatus(ourstatus);
    face.update();
}

void nethook::disconnect() {
    if(!fonline) return;

    bool waslogged = flogged;

    cutoff();
    fonline = flogged = false;
    http.cancelall();
    alloffline();

    if(waslogged) logger.putourstatus(proto, ourstatus, offline);
    log(logDisconnected);
    face.update();
}

void nethook::lost(const string &reason) {
    logline(reason);
    disconnect();
}

void nethook::refused(const string &reason) {
    logline(reason);
    manualstatus = offline;
    disconnect();
}

void nethook::setautostatus(imstatus st) {
    if(st == offline) {
	disconnect();

    } else if(!fonline) {
	connect();

    } else if(logged() && st != ourstatus) {
	logger.putourstatus(proto, ourstatus, st);
	ourstatus = st;
	sendstatus(st);
    }

    face.update();
}

void nethook::exectimers() {
    if(logged()) {
	/* once the user has looked at a chat, tell the other side */
	for(map<string, string>::iterator i = unseen.begin(); i != unseen.end(); ) {
	    icqcontact *c = find(i->first);

	    if(!c || lst.inlist(c->getdesc(), csignore)) {
		unseen.erase(i++);
	    } else if(!c->hasevents()) {
		markread(i->first, i->second);
		unseen.erase(i++);
	    } else {
		++i;
	    }
	}
    }
}

void nethook::main() {
    http.process();
}

void nethook::getsockets(fd_set &rfds, fd_set &wfds, fd_set &efds, int &hsocket) const {
    int fd = http.getfd();

    if(fd != -1) {
	FD_SET(fd, &rfds);
	hsocket = max(hsocket, fd);
    }
}

bool nethook::isoursocket(fd_set &rfds, fd_set &wfds, fd_set &efds) const {
    int fd = http.getfd();
    return fd != -1 && FD_ISSET(fd, &rfds);
}

void nethook::shutdown() {
    time_t end = time(0) + SHUTDOWN_WAIT;

    while(fonline && pending() && time(0) < end) {
	fd_set r, w, e;
	struct timeval tv = { 0, 200000 };
	int hsocket = 0;

	FD_ZERO(&r);
	FD_ZERO(&w);
	FD_ZERO(&e);
	getsockets(r, w, e, hsocket);

	if(select(hsocket+1, &r, &w, &e, &tv) > 0 && isoursocket(r, w, e)) main();
    }

    postponeall();

    if(fonline) {
	cutoff();
	fonline = flogged = false;
	http.cancelall();
    }
}

#endif
