/*
*
* centerim Matrix protocol handling class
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

#include "matrixhook.h"

#ifdef BUILD_MATRIX

#include "eventmanager.h"
#include "icqcontacts.h"
#include "icqface.h"

#define API             "/_matrix/client/v3"
#define SYNC_WAIT       30      /* seconds the server holds a request open */
#define MAX_TRIES       5
#define RETRY_DELAY     10

matrixhook mxhook;

matrixhook::matrixhook(): nethook(matrix), lastts(0), syncerrors(0) {
    fcapabs.insert(hookcapab::ssl);
    fcapabs.insert(hookcapab::optionalpassword);
    fcapabs.insert(hookcapab::conferencing);
}

matrixhook::~matrixhook() {
}

vector<accountparam> matrixhook::getaccountparams() const {
    vector<accountparam> r;
    r.push_back(accountparam("token", _("Access token (optional)"), true));
    return r;
}

// -- requests ----------------------------------------------------------------

httprequest matrixhook::request(const string &method, const string &path) const {
    httprequest r(method, baseurl + path);
    if(!token.empty()) r.headers.push_back("Authorization: Bearer " + token);
    return r;
}

void matrixhook::call(const string &method, const string &path, const json &body, answer done, long maxtime) {
    httprequest r = request(method, path);
    r.maxtime = maxtime;

    if(method != "GET") {
	r.headers.push_back("Content-Type: application/json");
	r.body = jdump(body);
    }

    r.done = [this, done](const httpresponse &resp) {
	json j = jparse(resp.body);

	/* the session was ended from elsewhere */
	if(resp.code == 401 && jstr(j, {"errcode"}) == "M_UNKNOWN_TOKEN" && logged()) {
	    setparam("token", "");
	    token = "";
	    lost(_("the session has expired, logging in again"));
	    return;
	}

	if(done) done(resp, j);
    };

    http.submit(r);
}

string matrixhook::failure(const httpresponse &r, const json &j) {
    string text = jstr(j, {"error"});
    return text.empty() ? r.describe() : text;
}

// -- what is remembered between the sessions ---------------------------------

string matrixhook::statefile() const {
    return conf->getconfigfname("matrix-state");
}

void matrixhook::loadstate() {
    ifstream f(statefile().c_str());
    stringstream buf;

    since = "";
    lastts = 0;
    rooms.clear();
    directs.clear();
    names.clear();

    if(!f.is_open()) return;
    buf << f.rdbuf();
    json j = jparse(buf.str());

    /* made by another account */
    if(jstr(j, {"account"}) != userid) return;

    since = jstr(j, {"since"});
    lastts = jint(j, {"lastts"});

    const json &jr = jget(j, {"rooms"});
    if(jr.is_object())
    for(json::const_iterator i = jr.begin(); i != jr.end(); ++i) {
	room &r = rooms[i.key()];
	r.name = jstr(*i, {"name"});
	r.alias = jstr(*i, {"alias"});
	r.direct = jstr(*i, {"direct"});
	r.encrypted = jbool(*i, {"encrypted"});
	r.joined = true;
	r.fresh = false;
	if(!r.direct.empty()) directs[r.direct] = i.key();
    }

    const json &jn = jget(j, {"names"});
    if(jn.is_object())
    for(json::const_iterator i = jn.begin(); i != jn.end(); ++i)
	if(i->is_string()) names[i.key()] = i->get<string>();
}

void matrixhook::savestate() {
    json j;

    j["account"] = userid;
    j["since"] = since;
    j["lastts"] = lastts;
    j["rooms"] = json::object();
    j["names"] = names;

    for(map<string, room>::const_iterator i = rooms.begin(); i != rooms.end(); ++i) {
	if(!i->second.joined) continue;

	json &r = j["rooms"][i->first];
	r["name"] = i->second.name;
	r["alias"] = i->second.alias;
	r["direct"] = i->second.direct;
	r["encrypted"] = i->second.encrypted;
    }

    string fname = statefile(), tname = fname + ".tmp";
    ofstream f(tname.c_str());

    if(f.is_open()) {
	f << jdump(j);
	f.close();
	if(f.good()) ::rename(tname.c_str(), fname.c_str());
    }
}

void matrixhook::forget() {
    rooms.clear();
    directs.clear();
    names.clear();
    since = "";
    lastts = 0;
    unlink(statefile().c_str());
}

// -- logging in --------------------------------------------------------------

void matrixhook::connect() {
    icqconf::imaccount acc = conf->getourid(proto);

    log(logConnecting);

    http.cancelall();
    flogged = false;
    fonline = true;
    syncerrors = 0;
    sending.clear();
    creating.clear();

    /* a token belongs to the account that it was made for */
    account = acc.nickname + " " + acc.server;
    token = acc.additional["token"];
    if(!acc.additional["tokenfor"].empty() && acc.additional["tokenfor"] != account)
	token = "";

    discover();
}

/* "@me:example.org" is served by whatever https://example.org/.well-known
 * points to */
void matrixhook::discover() {
    icqconf::imaccount acc = conf->getourid(proto);
    string server = acc.server, domain;
    string::size_type pos = acc.nickname.find(':');
    bool ssl = acc.additional["ssl"] != "0";

    if(pos != string::npos) domain = acc.nickname.substr(pos+1);
    if(server.empty() || (server == icqconf::defservers[matrix].server && !domain.empty())) {
	server = domain;

	/* the name may have a port of its own */
	baseurl = (string) (ssl ? "https://" : "http://") + server;
    } else {
	baseurl = (string) (ssl ? "https://" : "http://") + server;
	if(acc.port != (ssl ? 443 : 80)) baseurl += ":" + i2str(acc.port);
    }

    httprequest r("GET", baseurl + "/.well-known/matrix/client");
    r.maxtime = 20;

    r.done = [this, ssl](const httpresponse &resp) {
	string url;

	if(resp.ok()) url = jstr(jparse(resp.body), {"m.homeserver", "base_url"});
	while(!url.empty() && url[url.size()-1] == '/') url.erase(url.size()-1);

	/* never let it lead from a secured to an unsecured address */
	if(url.substr(0, 8) == "https://" || (!ssl && url.substr(0, 7) == "http://"))
	    baseurl = url;

	if(token.empty()) login(); else checktoken();
    };

    http.submit(r);
}

void matrixhook::login() {
    icqconf::imaccount acc = conf->getourid(proto);
    json j;

    if(acc.password.empty()) {
	refused(_("a password or an access token is needed, see the account manager"));
	return;
    }

    j["type"] = "m.login.password";
    j["identifier"] = { { "type", "m.id.user" }, { "user", toutf(acc.nickname) } };
    j["password"] = toutf(acc.password);
    j["initial_device_display_name"] = "CenterIM";
    if(!acc.additional["device"].empty() && acc.additional["tokenfor"] == account)
	j["device_id"] = acc.additional["device"];

    token = "";

    call("POST", API "/login", j, [this](const httpresponse &r, const json &j) {
	if(r.ok() && !jstr(j, {"access_token"}).empty()) {
	    token = jstr(j, {"access_token"});
	    userid = jstr(j, {"user_id"});
	    setparam("token", token);
	    setparam("tokenfor", account);
	    setparam("device", jstr(j, {"device_id"}));
	    begin();

	} else if(r.code == 403 || r.code == 400) {
	    refused(string(_("login failed: ")) + failure(r, j));

	} else if(r.code == 404) {
	    refused(_("there is no Matrix server at this address"));

	} else {
	    lost(string(_("login failed: ")) + failure(r, j));
	}
    });
}

void matrixhook::checktoken() {
    call("GET", API "/account/whoami", json(), [this](const httpresponse &r, const json &j) {
	if(r.ok() && !jstr(j, {"user_id"}).empty()) {
	    userid = jstr(j, {"user_id"});
	    setparam("tokenfor", account);
	    begin();

	} else if(r.code == 401) {
	    setparam("token", "");
	    login();

	} else {
	    lost(string(_("login failed: ")) + failure(r, j));
	}
    });
}

void matrixhook::begin() {
    loadstate();

    /* messages from before the first login are not news */
    if(!lastts) lastts = time(0)*1000LL;

    for(map<string, room>::const_iterator i = rooms.begin(); i != rooms.end(); ++i) {
	string id = contactof(i->first);
	if(id[0] == '#') setcontactstatus(id, available);
    }

    sync();
}

void matrixhook::cutoff() {
    if(!since.empty()) savestate();
    sending.clear();
    creating.clear();
}

// -- receiving ---------------------------------------------------------------

void matrixhook::sync() {
    json filter;
    string path = API "/sync?timeout=";

    filter["room"]["state"]["lazy_load_members"] = true;
    filter["room"]["timeline"]["limit"] = 50;
    filter["room"]["ephemeral"]["types"] = json::array();

    /* the first answer should come at once */
    path += i2str(logged() ? SYNC_WAIT*1000 : 0);
    path += "&filter=" + httpqueue::escape(jdump(filter));

    if(!since.empty()) path += "&since=" + httpqueue::escape(since);

    switch(logged() ? ourstatus : manualstatus) {
	case invisible: path += "&set_presence=offline"; break;
	case away:
	case notavail:
	case occupied:
	case outforlunch: path += "&set_presence=unavailable"; break;
	default: break;
    }

    call("GET", path, json(), [this](const httpresponse &r, const json &j) {
	if(!r.ok() || jstr(j, {"next_batch"}).empty()) {
	    if(++syncerrors > 3 || !logged()) {
		lost(string(_("connection lost: ")) + failure(r, j));
	    } else {
		retryat["sync"] = timer_current + max(r.retryafter, (long) 5*syncerrors);
	    }
	    return;
	}

	syncerrors = 0;
	gotsync(j);
	since = jstr(j, {"next_batch"});
	savestate();

	if(!logged()) {
	    loggedin();
	    for(map<string, deque<outgoing> >::const_iterator i = outbox.begin(); i != outbox.end(); ++i)
		retryat[i->first] = timer_current;
	}

	sync();
    }, SYNC_WAIT + 60);
}

void matrixhook::gotsync(const json &j) {
    const json &acc = jget(j, {"account_data", "events"});
    const json &pres = jget(j, {"presence", "events"});
    json::const_iterator i;

    if(acc.is_array())
    for(i = acc.begin(); i != acc.end(); ++i) {
	const json &content = jget(*i, {"content"});

	if(jstr(*i, {"type"}) == "m.direct" && content.is_object())
	for(json::const_iterator u = content.begin(); u != content.end(); ++u) {
	    if(u->is_array())
	    for(json::const_iterator r = u->begin(); r != u->end(); ++r)
		if(r->is_string()) setdirect(u.key(), r->get<string>());
	}
    }

    const json &joined = jget(j, {"rooms", "join"});
    if(joined.is_object())
    for(i = joined.begin(); i != joined.end(); ++i)
	gotroom(i.key(), *i, since.empty());

    const json &invited = jget(j, {"rooms", "invite"});
    if(invited.is_object())
    for(i = invited.begin(); i != invited.end(); ++i)
	gotinvite(i.key(), *i);

    const json &left = jget(j, {"rooms", "leave"});
    if(left.is_object())
    for(i = left.begin(); i != left.end(); ++i) {
	map<string, room>::iterator ir = rooms.find(i.key());

	if(ir != rooms.end() && ir->second.joined) {
	    string id = contactof(i.key());
	    ir->second.joined = false;
	    if(directs[ir->second.direct] == i.key()) directs.erase(ir->second.direct);
	    if(id[0] == '#') setcontactstatus(id, offline);
	}
    }

    if(pres.is_array())
    for(i = pres.begin(); i != pres.end(); ++i) {
	string st = jstr(*i, {"content", "presence"});
	setcontactstatus(jstr(*i, {"sender"}), st == "online" ? available :
	    st == "unavailable" ? away : offline);
    }
}

void matrixhook::setdirect(const string &user, const string &id) {
    if(user.empty() || user[0] != '@') return;

    room &r = rooms[id];
    string old = contactof(id);

    r.direct = user;
    directs[user] = id;

    /* the room may already be on the list as a channel */
    icqcontact *c = find(old);
    if(old != user && c) {
	internalchange guard(*this);

	if(!find(user)) c->setdesc(desc(user));
	    else clist.remove(c->getdesc());

	face.relaxedupdate();
    }
}

void matrixhook::gotstate(const string &id, const json &ev) {
    string type = jstr(ev, {"type"}), key = jstr(ev, {"state_key"});
    const json &content = jget(ev, {"content"});
    room &r = rooms[id];

    if(type == "m.room.name") {
	r.name = jstr(content, {"name"});

    } else if(type == "m.room.canonical_alias") {
	r.alias = jstr(content, {"alias"});

    } else if(type == "m.room.encryption") {
	/* there is no way back, says the specification */
	r.encrypted = true;

    } else if(type == "m.room.member") {
	string name = jstr(content, {"displayname"});

	if(!name.empty() && names[key] != name) {
	    names[key] = name;
	    rename(key, name);
	}

	/* a direct chat that is just being created here */
	if(creating.count(key) && jbool(content, {"is_direct"}))
	    setdirect(key, id);

	if(key == userid && jstr(content, {"membership"}) == "join")
	    r.joinedts = jint(ev, {"origin_server_ts"});
    }
}

void matrixhook::gotroom(const string &id, const json &j, bool initial) {
    const json &state = jget(j, {"state", "events"});
    const json &timeline = jget(j, {"timeline", "events"});
    const json &heroes = jget(j, {"summary", "m.heroes"});
    json::const_iterator i;
    room &r = rooms[id];
    bool isnew = !r.joined;

    r.joined = true;

    if(state.is_array())
    for(i = state.begin(); i != state.end(); ++i)
	gotstate(id, *i);

    if(heroes.is_array()) {
	r.heroes.clear();
	for(i = heroes.begin(); i != heroes.end(); ++i)
	    if(i->is_string()) r.heroes.push_back(i->get<string>());
    }

    /* the names are needed before the messages are shown */
    if(timeline.is_array())
    for(i = timeline.begin(); i != timeline.end(); ++i)
	if(i->is_object() && i->count("state_key")) gotstate(id, *i);

    string cid = contactof(id);

    if(isnew || !find(cid)) obtain(cid, roomname(id));
	else rename(cid, roomname(id));

    if(cid[0] == '#') setcontactstatus(cid, available);

    if(jbool(j, {"timeline", "limited"}) && !initial && !r.fresh)
	logline(string(_("some older messages were skipped in ")) + fromutf(roomname(id)));

    if(timeline.is_array())
    for(i = timeline.begin(); i != timeline.end(); ++i)
	gotevent(id, *i, r.fresh);

    r.fresh = false;
}

void matrixhook::gotevent(const string &id, const json &ev, bool history) {
    string type = jstr(ev, {"type"}), sender = jstr(ev, {"sender"});
    string cid = contactof(id), text;
    long long ts = jint(ev, {"origin_server_ts"});
    const json &content = jget(ev, {"content"});
    room &r = rooms[id];
    bool own = sender == userid, emote = false;

    /* With "since" the server only sends what is new. The first time it
     * sends the end of the history. */
    if(since.empty() && ts <= lastts) return;

    /* A room we have just joined starts with what was said before. That is
     * only interesting if it was said to us. */
    if(history && r.direct.empty() && ts < r.joinedts) return;

    /* sent from here */
    if(own && !jstr(ev, {"unsigned", "transaction_id"}).empty()) return;

    if(type == "m.room.message" || type == "m.sticker") {
	text = describe(content, sender, emote);
	if(text.empty()) return;

    } else if(type == "m.room.encrypted") {
	if(own || (cid[0] == '#' && r.warned)) return;
	text = _("[an encrypted message, CenterIM cannot read it]");
	r.warned = true;

    } else if(type == "m.room.tombstone") {
	notify(cid, string(_("This room was replaced by another one: ")) + jstr(content, {"replacement_room"}));
	return;

    } else {
	return;
    }

    if(ts > lastts) lastts = ts;

    if(emote) text = "* " + username(sender) + " " + text;
	else if(!own && cid[0] == '#') text = username(sender) + ": " + text;

    received(cid, text, ts/1000, own);

    if(!own) unseen[cid] = id + " " + jstr(ev, {"event_id"});
}

string matrixhook::describe(const json &content, const string &sender, bool &emote) const {
    string type = jstr(content, {"msgtype"}), body = jstr(content, {"body"}), what;

    if(jstr(content, {"m.relates_to", "rel_type"}) == "m.replace") {
	const json &fresh = jget(content, {"m.new_content"});
	return string(_("[edited] ")) + jstr(fresh, {"body"});
    }

    emote = type == "m.emote";

    if(type == "m.image") what = _("image"); else
    if(type == "m.video") what = _("video"); else
    if(type == "m.audio") what = _("audio"); else
    if(type == "m.file") what = _("file"); else
    if(type == "m.location") return body + " " + jstr(content, {"geo_uri"}); else
    if(type.empty() && !jstr(content, {"url"}).empty()) what = _("sticker"); else
	return body;

    string url = jstr(content, {"url"});
    if(url.empty()) url = jstr(content, {"file", "url"});
    return "[" + what + "] " + body + (url.empty() ? "" : "\n" + url);
}

/* The invitation appears as an authorization request in a channel. Accepting
 * it joins the room. */
void matrixhook::gotinvite(const string &id, const json &j) {
    const json &events = jget(j, {"invite_state", "events"});
    string inviter;
    bool direct = false;

    if(rooms[id].joined) return;

    if(events.is_array())
    for(json::const_iterator i = events.begin(); i != events.end(); ++i) {
	gotstate(id, *i);

	if(jstr(*i, {"type"}) == "m.room.member" && jstr(*i, {"state_key"}) == userid) {
	    inviter = jstr(*i, {"sender"});
	    direct = jbool(*i, {"content", "is_direct"});
	}
    }

    room &r = rooms[id];
    if(direct) r.heroes.assign(1, inviter);

    string text = username(inviter) + " <" + inviter + "> " +
	(direct ? _("wants to chat with you") : _("invites you to the room ") + roomname(id));

    internalchange guard(*this);

    obtain("#" + id, roomname(id));
    em.store(imauthorization(desc("#" + id), imevent::incoming, imauthorization::Request, fromutf(text)));

    if(direct) creating.insert("invite " + id + " " + inviter);
}

// -- names -------------------------------------------------------------------

string matrixhook::contactof(const string &roomid) const {
    map<string, room>::const_iterator i = rooms.find(roomid);

    if(i != rooms.end() && !i->second.direct.empty()) {
	/* if there are several rooms with somebody, only one is the chat */
	map<string, string>::const_iterator d = directs.find(i->second.direct);
	if(d != directs.end() && d->second == roomid) return i->second.direct;
    }

    return "#" + roomid;
}

string matrixhook::roomof(const string &contactid) const {
    if(contactid[0] == '#') return contactid.substr(1);
    map<string, string>::const_iterator d = directs.find(contactid);
    return d == directs.end() ? "" : d->second;
}

string matrixhook::username(const string &user) const {
    map<string, string>::const_iterator i = names.find(user);
    if(i != names.end() && !i->second.empty()) return i->second;
    return user.substr(0, user.find(':'));
}

string matrixhook::roomname(const string &roomid) const {
    map<string, room>::const_iterator i = rooms.find(roomid);
    string r;

    if(i == rooms.end()) return roomid;
    const room &m = i->second;

    if(!m.direct.empty()) return username(m.direct);
    if(!m.name.empty()) return m.name;
    if(!m.alias.empty()) return m.alias;

    for(vector<string>::const_iterator h = m.heroes.begin(); h != m.heroes.end(); ++h)
	r += (r.empty() ? "" : ", ") + username(*h);

    return r.empty() ? roomid : r;
}

// -- sending -----------------------------------------------------------------

bool matrixhook::send(const imevent &ev) {
    string id = nicktoid(ev.getcontact().nickname), text;
    json content;

    if(!logged()) return false;

    if(ev.gettype() == imevent::authorization) {
	const imauthorization &a = static_cast<const imauthorization &>(ev);

	switch(a.getauthtype()) {
	    case imauthorization::Granted: join(roomof(id), id); break;
	    case imauthorization::Rejected:
		call("POST", API "/rooms/" + httpqueue::escape(roomof(id)) + "/leave", json::object(), answer());
		break;
	    default: return false;
	}
	return true;

    } else if(ev.gettype() == imevent::message || ev.gettype() == imevent::url) {
	text = toutf(ev.gettext());

    } else {
	return false;
    }

    if(rooms[roomof(id)].encrypted) {
	notifylater(id, _("The message was NOT sent: this room is encrypted, and CenterIM does not support encrypted rooms yet."));
	return true;
    }

    if(text.substr(0, 4) == "/me ") {
	content["msgtype"] = "m.emote";
	text.erase(0, 4);
    } else {
	content["msgtype"] = "m.text";
    }

    content["body"] = text;

    static unsigned long counter = 0;
    outgoing o;
    o.txnid = "cim" + i2str(time(0)) + "." + i2str(getpid()) + "." + i2str(++counter);
    o.content = content;
    o.ev = ev.getevent();
    o.tries = 0;

    outbox[id].push_back(o);
    deliver(id);
    return true;
}

void matrixhook::deliver(const string &contactid) {
    map<string, deque<outgoing> >::iterator i = outbox.find(contactid);

    if(i == outbox.end() || i->second.empty() || sending.count(contactid)) return;

    string rid = roomof(contactid);

    if(rid.empty()) {
	createdirect(contactid);
	return;
    }

    outgoing &o = i->second.front();
    o.tries++;
    sending.insert(contactid);

    /* the same transaction id makes repeating the request harmless */
    call("PUT", API "/rooms/" + httpqueue::escape(rid) + "/send/m.room.message/" + o.txnid, o.content,
	[this, contactid](const httpresponse &r, const json &j) { delivered(contactid, r, j); });
}

void matrixhook::delivered(const string &contactid, const httpresponse &r, const json &j) {
    deque<outgoing> &q = outbox[contactid];

    sending.erase(contactid);
    if(q.empty()) return;

    if(r.ok()) {
	delete q.front().ev;
	q.pop_front();
	if(q.empty()) outbox.erase(contactid);
	    else deliver(contactid);

    } else if((!r.code || r.code == 429 || r.code >= 500) && q.front().tries < MAX_TRIES) {
	long delay = r.retryafter ? r.retryafter : jint(j, {"retry_after_ms"})/1000 + 1;
	retryat[contactid] = timer_current + (r.code == 429 ? delay : RETRY_DELAY);

    } else {
	undeliverable(contactid, failure(r, j));
    }
}

void matrixhook::undeliverable(const string &contactid, const string &reason) {
    deque<outgoing> &q = outbox[contactid];

    if(!q.empty()) {
	notify(contactid, string(_("The message was NOT delivered: ")) + reason + "\n\n" + jstr(q.front().content, {"body"}));
	delete q.front().ev;
	q.pop_front();
    }

    if(q.empty()) outbox.erase(contactid);
	else deliver(contactid);
}

void matrixhook::createdirect(const string &user) {
    json j;

    if(!creating.insert(user).second) return;

    j["is_direct"] = true;
    j["preset"] = "trusted_private_chat";
    j["invite"] = json::array({ user });

    call("POST", API "/createRoom", j, [this, user](const httpresponse &r, const json &j) {
	string id = jstr(j, {"room_id"});

	creating.erase(user);

	if(!r.ok() || id.empty()) {
	    while(outbox.count(user)) undeliverable(user, failure(r, j));
	    return;
	}

	rooms[id].joined = true;
	setdirect(user, id);

	/* let the other clients know it, too */
	json d;
	for(map<string, room>::const_iterator i = rooms.begin(); i != rooms.end(); ++i)
	    if(!i->second.direct.empty()) d[i->second.direct].push_back(i->first);

	call("PUT", API "/user/" + httpqueue::escape(userid) + "/account_data/m.direct", d, answer());
	deliver(user);
    });
}

void matrixhook::exectimers() {
    nethook::exectimers();

    if(!logged()) return;

    for(map<string, time_t>::iterator i = retryat.begin(); i != retryat.end(); ) {
	if(i->second <= timer_current) {
	    string what = i->first;
	    retryat.erase(i++);
	    if(what == "sync") sync(); else deliver(what);
	} else {
	    ++i;
	}
    }
}

bool matrixhook::pending() const {
    return !outbox.empty();
}

void matrixhook::postponeall() {
    for(map<string, deque<outgoing> >::iterator i = outbox.begin(); i != outbox.end(); ++i) {
	for(deque<outgoing>::iterator o = i->second.begin(); o != i->second.end(); ++o) {
	    em.postpone(*o->ev);
	    delete o->ev;
	}
    }

    outbox.clear();
}

void matrixhook::markread(const string &id, const string &mark) {
    string::size_type pos = mark.find(' ');
    string rid = mark.substr(0, pos), eid = mark.substr(pos+1);
    json j;

    j["m.fully_read"] = eid;
    j["m.read"] = eid;
    call("POST", API "/rooms/" + httpqueue::escape(rid) + "/read_markers", j, answer());
}

void matrixhook::sendstatus(imstatus st) {
    json j;

    j["presence"] = st == invisible ? "offline" :
	st == available || st == freeforchat ? "online" : "unavailable";

    call("PUT", API "/presence/" + httpqueue::escape(userid) + "/status", j, answer());
}

// -- the contact list --------------------------------------------------------

void matrixhook::join(const string &idoralias, const string &contactid) {
    string target = idoralias, server;
    string::size_type pos = userid.find(':');

    if(pos != string::npos) server = userid.substr(pos);
    if(target[0] == '#' && target.find(':') == string::npos) target += server;

    string path = API "/join/" + httpqueue::escape(target);

    /* a server that knows the room, for ids that come from elsewhere */
    if(target[0] == '!' && (pos = target.find(':')) != string::npos)
	path += "?via=" + httpqueue::escape(target.substr(pos+1)) + "&server_name=" + httpqueue::escape(target.substr(pos+1));

    call("POST", path, json::object(), [this, target, server, contactid](const httpresponse &r, const json &j) {
	string id = jstr(j, {"room_id"});

	if(r.ok() && !id.empty()) {
	    rooms[id].joined = true;

	    /* was it an invitation to a direct chat? */
	    for(set<string>::iterator i = creating.begin(); i != creating.end(); ++i) {
		string prefix = "invite " + id + " ";
		if(!i->compare(0, prefix.size(), prefix)) {
		    setdirect(i->substr(prefix.size()), id);
		    creating.erase(i);
		    break;
		}
	    }

	    /* the contact was added by the alias, continue with the id */
	    icqcontact *c = find(contactid);
	    string cid = contactof(id);

	    if(c && contactid != cid) {
		internalchange guard(*this);
		if(!find(cid)) c->setdesc(desc(cid));
		    else clist.remove(c->getdesc());
	    }

	    if(cid[0] == '#') setcontactstatus(cid, available);
	    face.update();

	} else if(r.code == 404 && target[0] == '#' && target.substr(min(target.find(':'), target.size())) == server) {
	    /* "Join/create a channel" */
	    json body;
	    string local = target.substr(1, target.find(':')-1);

	    body["room_alias_name"] = local;
	    body["name"] = local;
	    body["preset"] = "private_chat";

	    call("POST", API "/createRoom", body, [this, target, contactid](const httpresponse &r, const json &j) {
		if(r.ok()) {
		    logline(string(_("created the private room ")) + fromutf(target));
		    join(target, contactid);
		} else {
		    logline(string(_("cannot create the room: ")) + failure(r, j));
		    setcontactstatus(contactid, offline);
		}
	    });

	} else {
	    logline(string(_("cannot join ")) + fromutf(target) + ": " + failure(r, j));
	    setcontactstatus(contactid, offline);
	}
    });
}

void matrixhook::sendnewuser(const imcontact &ic) {
    string id = nicktoid(ic.nickname);

    if(internal || !logged()) return;

    if(id[0] != '#') {
	requestinfo(ic);

    } else {
	/* "#!id:server" is a room id, "#name:server" an alias */
	string rid = id.size() > 1 && id[1] == '!' ? id.substr(1) : id;
	if(!rooms.count(rid) || !rooms[rid].joined) join(rid, id);
    }
}

void matrixhook::removeuser(const imcontact &ic) {
    string id = nicktoid(ic.nickname), rid = roomof(id);

    /* a direct chat is only taken off the list */
    if(internal || !logged() || id[0] != '#') return;

    if(rooms.count(rid) && rooms[rid].joined) {
	rooms[rid].joined = false;
	call("POST", API "/rooms/" + httpqueue::escape(rid) + "/leave", json::object(),
	    [this](const httpresponse &r, const json &j) {
		if(!r.ok()) logline(string(_("cannot leave the room: ")) + failure(r, j));
	    });
    }
}

void matrixhook::requestinfo(const imcontact &ic) {
    string id = nicktoid(ic.nickname);

    if(!logged() || id[0] != '@') return;

    call("GET", API "/profile/" + httpqueue::escape(id), json(), [this, id](const httpresponse &r, const json &j) {
	string name = jstr(j, {"displayname"});
	icqcontact *c = find(id);

	if(!r.ok()) {
	    logline(fromutf(id) + ": " + failure(r, j));
	    return;
	}

	if(!name.empty()) names[id] = name;

	if(c) {
	    rename(id, name);
	} else {
	    c = clist.get(contactroot);
	    c->setnick(fromutf(name));
	}

	icqcontact::basicinfo bi = c->getbasicinfo();
	bi.fname = fromutf(name);
	c->setbasicinfo(bi);
    });
}

void matrixhook::lookup(const imsearchparams &params, verticalmenu &dest) {
    searchdest = &dest;
    clearfound();

    if(!params.room.empty()) {
	string rid = roomof(nicktoid(params.room));

	call("GET", API "/rooms/" + httpqueue::escape(rid) + "/joined_members", json(),
	    [this](const httpresponse &r, const json &j) {
		vector<pair<string, string> > lst;
		const json &m = jget(j, {"joined"});

		if(m.is_object())
		for(json::const_iterator i = m.begin(); i != m.end(); ++i) {
		    string name = jstr(*i, {"display_name"});
		    lst.push_back(make_pair(i.key(), name.empty() ? i.key() : name));
		}

		showfound(lst, true);
	    });

    } else {
	string what = toutf(params.nick);
	json q;

	q["search_term"] = what;
	q["limit"] = 50;

	call("POST", API "/user_directory/search", q, [this, what](const httpresponse &r, const json &j) {
	    vector<pair<string, string> > lst;
	    const json &m = jget(j, {"results"});
	    bool exact = false;

	    if(m.is_array())
	    for(json::const_iterator i = m.begin(); i != m.end(); ++i) {
		string id = jstr(*i, {"user_id"}), name = jstr(*i, {"display_name"});
		exact = exact || id == what;
		lst.push_back(make_pair(id, name.empty() ? id : name));
	    }

	    /* people on other servers aren't always in the directory */
	    if(!exact && what[0] == '@' && what.find(':') != string::npos)
		lst.insert(lst.begin(), make_pair(what, what));

	    showfound(lst);
	});
    }
}

void matrixhook::ouridchanged(const icqconf::imaccount &ia) {
    icqconf::imaccount acc = ia;

    if(ia.empty() && !token.empty()) {
	/* the account was dropped, end the session on the server */
	http.submit([this]() {
	    httprequest r = request("POST", API "/logout");
	    r.headers.push_back("Content-Type: application/json");
	    r.body = "{}";
	    return r;
	}());

	token = "";
	forget();
    }
}

#endif
