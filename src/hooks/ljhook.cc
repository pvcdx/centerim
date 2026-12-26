/*
*
* centerim livejournal protocol handling class (sick)
* $Id: ljhook.cc,v 1.28 2004/11/11 13:42:05 konst Exp $
*
* Copyright (C) 2003-2004 by Konstantin Klyagin <k@thekonst.net>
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
* You should have received a copy of the GNU General Public License
* along with this program; if not, write to the Free Software
* Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307
* USA
*
*/

#include "icqcommon.h"

#ifdef BUILD_LJ

#include <centerim.h>
#include "ljhook.h"
#include "rsshook.h"
#include "icqface.h"
#include "eventmanager.h"
#include "icqcontacts.h"

#include <sys/utsname.h>

ljhook lhook;

#define PERIOD_FRIENDS  3600

#define NOTIFBUF 512

ljhook::ljhook(): abstracthook(livejournal), fonline(false), sdest(0) {
    fcapabs.insert(hookcapab::nochat);
}

ljhook::~ljhook() {
}

void ljhook::init() {
    manualstatus = conf->getstatus(proto);
    journals = vector<string>(1, conf->getourid(proto).nickname);
}

/* The site talks HTTPS. Plain HTTP is only used if another server was set up
 * with port 80. */
string ljhook::getsiteurl() const {
    icqconf::imaccount acc = conf->getourid(proto);
    string host = lo(acc.server);
    static const string site = "livejournal.com";

    if(host.empty() || (host.size() >= site.size() && !host.compare(host.size()-site.size(), site.size(), site)))
	return "https://www." + site;

    if(acc.port == 80) return "http://" + host;
    if(acc.port == 443 || !acc.port) return "https://" + host;
    return "https://" + host + ":" + i2str(acc.port);
}

void ljhook::request(RequestType t, const string &url, const httpparams &params) {
    httprequest r(params.empty() ? "GET" : "POST", url);

    if(!params.empty()) r.setform(params);
    r.done = [this, t](const httpresponse &resp) { answered(t, resp); };
    http.submit(r);
}

/* parameters that every call to the site's interface starts with */
httpparams ljhook::callparams(const string &mode) const {
    httpparams p;
    p.push_back(make_pair("mode", mode));
    p.push_back(make_pair("user", username));
    p.push_back(make_pair("hpassword", md5pass));
    return p;
}

void ljhook::connect() {
    icqconf::imaccount acc = conf->getourid(proto);

    baseurl = getsiteurl() + "/interface/flat";
    md5pass = getmd5(acc.password);
    username = acc.nickname;

    log(logConnecting);

    httpparams p = callparams("login");
    p.push_back(make_pair("getmoods", "1"));
    p.push_back(make_pair("getpickws", "1"));

    struct utsname un;
    string clientver;

    if(!uname(&un)) clientver = un.sysname;
	else clientver = "GNU";

    clientver += string("-") + PACKAGE + "/" + centerim::version;

    p.push_back(make_pair("clientversion", clientver));

    self = imcontact(username + "@lj", livejournal);

    fonline = true;

    request(reqLogin, baseurl, p);

    moods = vector<string>(1, "");
    pictures = vector<string>(1, "");
}

void ljhook::disconnect() {
    if(fonline) {
	fonline = false;
	http.cancelall();
	log(logDisconnected);
	if(flogged) {
	    flogged = false;
	    icqcontact *c = clist.get(self);
	    if(c) c->setstatus(offline);
	}
    }
}

void ljhook::exectimers() {
    if(logged())
    if(timer_current-timer_getfriends >= PERIOD_FRIENDS) {
	requestfriends();
	timer_getfriends = timer_current;
    }
}

void ljhook::main() {
    http.process();
}

void ljhook::getsockets(fd_set &rs, fd_set &ws, fd_set &es, int &hsocket) const {
    int fd = http.getfd();

    if(fd != -1) {
	hsocket = max(hsocket, fd);
	FD_SET(fd, &rs);
    }
}

bool ljhook::isoursocket(fd_set &rs, fd_set &ws, fd_set &es) const {
    int fd = http.getfd();
    return fd != -1 && FD_ISSET(fd, &rs);
}

bool ljhook::online() const {
    return fonline;
}

bool ljhook::logged() const {
    return fonline && flogged;
}

bool ljhook::isconnecting() const {
    return fonline && !flogged;
}

bool ljhook::enabled() const {
    return true;
}

bool ljhook::send(const imevent &asev) {
    if(!logged()) return false;

    bool ret = false;
    imevent *sev;

    if(asev.gettype() == imevent::xml) sev = asev.getevent(); else {
	sev = new imxmlevent(asev.getcontact(), asev.getdirection(), asev.gettext());
	static_cast<imxmlevent *>(sev)->setfield("_eventkind", "posting");

    }

    if(sev->gettype() == imevent::xml) {
	const imxmlevent *m = static_cast<const imxmlevent *> (sev);
	httpparams p;

	if(m->getfield("_eventkind") == "posting") {
	    p = callparams("postevent");
	    p.push_back(make_pair("event", rusconv("ku", m->gettext())));
	    p.push_back(make_pair("ver", "1"));

	    time_t t = m->gettimestamp();
	    struct tm *tm = localtime(&t);

	    p.push_back(make_pair("year", i2str(tm->tm_year+1900)));
	    p.push_back(make_pair("mon", i2str(tm->tm_mon+1)));
	    p.push_back(make_pair("day", i2str(tm->tm_mday)));
	    p.push_back(make_pair("hour", i2str(tm->tm_hour)));
	    p.push_back(make_pair("min", i2str(tm->tm_min)));

	    p.push_back(make_pair("lineendings", "unix"));
	    p.push_back(make_pair("security", m->getfield("security")));
	    p.push_back(make_pair("allowmask", "0"));

	    if(!m->field_empty("journal")) p.push_back(make_pair("usejournal", m->getfield("journal")));
	    if(!m->field_empty("subject")) p.push_back(make_pair("subject", rusconv("ku", m->getfield("subject"))));
	    if(!m->field_empty("mood")) p.push_back(make_pair("prop_current_mood", rusconv("ku", m->getfield("mood"))));
	    if(!m->field_empty("music")) p.push_back(make_pair("prop_current_music", rusconv("ku", m->getfield("music"))));
	    if(!m->field_empty("taglist")) p.push_back(make_pair("prop_taglist", rusconv("ku", m->getfield("taglist"))));
	    if(!m->field_empty("picture")) p.push_back(make_pair("prop_picture_keyword", m->getfield("picture")));

	    if(!m->field_empty("preformatted")) p.push_back(make_pair("prop_opt_preformatted", "1"));
	    if(!m->field_empty("nocomments")) p.push_back(make_pair("prop_opt_nocomments", "1"));
	    if(!m->field_empty("backdated")) p.push_back(make_pair("prop_opt_backdated", "1"));
	    if(!m->field_empty("noemail")) p.push_back(make_pair("prop_opt_noemail", "1"));

	    request(reqPost, baseurl, p);
	    ret = true;

	} else if(m->getfield("_eventkind") == "comment") {
	    icqconf::imaccount acc = conf->getourid(proto);

	    string journal = clist.get(sev->getcontact())->getnick();
	    journal.erase(journal.find("@"));

	    p.push_back(make_pair("parenttalkid", "0"));
	    p.push_back(make_pair("itemid", m->getfield("replyto")));
	    p.push_back(make_pair("journal", journal));
	    p.push_back(make_pair("usertype", "user"));
	    p.push_back(make_pair("userpost", acc.nickname));
	    p.push_back(make_pair("password", acc.password));
	    p.push_back(make_pair("do_login", "0"));
	    p.push_back(make_pair("subject", ""));
	    p.push_back(make_pair("body", rusconv("ku", sev->gettext())));
	    p.push_back(make_pair("subjecticon", "none"));
	    p.push_back(make_pair("prop_opt_preformatted", "1"));
	    p.push_back(make_pair("submitpost", "1"));
	    p.push_back(make_pair("do_spellcheck", "0"));

	    request(reqPostComment, getsiteurl() + "/talkpost_do.bml", p);
	    ret = true;
	}
    }

    delete sev;
    return ret;
}

void ljhook::sendnewuser(const imcontact &ic) {
    int npos;
    icqcontact *c;

    if(logged())
    if(ic.pname == rss)
    if((c = clist.get(ic)))
    if((npos = c->getnick().find("@lj")) != -1) {
	httpparams p = callparams("editfriends");

	p.push_back(make_pair("editfriend_add_1_user", c->getnick().substr(0, npos)));

	request(reqAddFriend, baseurl, p);
    }
}

void ljhook::removeuser(const imcontact &ic) {
    int npos;
    icqcontact *c;

    if(logged())
    if(conf->getourid(proto).additional["importfriends"] == "1")
    if((c = clist.get(ic)))
    if((npos = c->getnick().find("@lj")) != -1) {
	string nick = c->getnick().substr(0, npos);

	if(c->getworkinfo().homepage == getfeedurl(nick)) {
	    httpparams p = callparams("editfriends");

	    p.push_back(make_pair((string) "editfriend_delete_" + nick, "1"));

	    request(reqDelFriend, baseurl, p);
	}
    }
}

void ljhook::setautostatus(imstatus st) {
    if(st == offline) {
	if(getstatus() != offline) disconnect();

    } else {
	if(getstatus() == offline) connect();

    }
}

imstatus ljhook::getstatus() const {
    return flogged ? available : offline;
}

void ljhook::requestinfo(const imcontact &ic) {
    int npos;
    icqcontact *c = clist.get(ic);

    if(c) {
	icqcontact::moreinfo m = c->getmoreinfo();
	if((npos = c->getnick().find("@lj")) != -1) {
	    m.homepage = getfeedurl(c->getnick().substr(0, npos));
	    c->setmoreinfo(m);
	}
    }
}

void ljhook::lookup(const imsearchparams &params, verticalmenu &dest) {
    while(!foundguys.empty()) {
	delete foundguys.back();
	foundguys.pop_back();
    }

    if(params.reverse) {
	icqcontact *c = clist.get(self);

	if(c) {
	    string lst = c->getbasicinfo().zip, buf;
	    while(!(buf = getword(lst)).empty()) {
		imcontact ic(0, rss);
		ic.nickname = getfeedurl(buf);
		c = new icqcontact(ic);

		c->setnick(buf + "@lj");
		c->setdispnick(c->getnick());
		c->excludefromlist();

		dest.additem(conf->getcolor(cp_clist_rss), c, (string) " " + c->getnick());
		foundguys.push_back(c);
	    }

	    face.findready();
	    face.log(_("+ [lj] user lookup finished"));
	    dest.redraw();
	}

    } else {
	request(reqLookup, getfeedurl(params.nick), httpparams());

	sdest = &dest;
	lookfor = params.nick;
    }
}

void ljhook::stoplookup() {
    sdest = 0;
}

void ljhook::requestawaymsg(const imcontact &c) {
}

void ljhook::requestversion(const imcontact &c) {
}

void ljhook::ping(const imcontact &c) {
}

void ljhook::ouridchanged(const icqconf::imaccount &ia) {
}

void ljhook::updatecontact(icqcontact *c) {
}

// ----------------------------------------------------------------------------

void ljhook::requestfriends() {
    httpparams p = callparams("getfriends");
    p.push_back(make_pair("includefriendof", "1"));
    p.push_back(make_pair("includebdays", "1"));

    request(reqGetFriends, baseurl, p);
}

// ----------------------------------------------------------------------------

void ljhook::answered(RequestType type, const httpresponse &resp) {
    int npos, count, i, k;
    string content = resp.body, pname;
    map<string, string> params;
    icqcontact *c;

    if(type != reqLookup) {
	if(!resp.ok() || content.empty()) {
	    face.log(_("+ [lj] HTTP failed: %s"), resp.describe().c_str());
	    disconnect();
	    return;
	}

	while((npos = content.find("\r")) != -1)
	    content.erase(npos, 1);

	while((npos = content.find("\n")) != -1) {
	    pname = content.substr(0, npos);
	    content.erase(0, npos+1);

	    if((npos = content.find("\n")) == -1)
		npos = content.size();

	    params[pname] = content.substr(0, npos);

	    if(npos != content.size()) content.erase(0, npos+1);
		else content = "";
	}
    }

    if(isconnecting() && type == reqLogin) {
	fonline = true;

	if(params["success"] == "OK") {
	    flogged = true;
	    log(logLogged);
	    face.update();
	    setautostatus(manualstatus);

	    if(!(c = clist.get(self))) {
		c = clist.addnew(self, false);
		requestinfo(self);
	    }

	    count = atoi(params["mood_count"].c_str());
	    for(i = 1; i < count; i++)
		moods.push_back(params[(string) "mood_" + i2str(i) + "_name"]);

	    count = atoi(params["pickw_count"].c_str());
	    for(i = 1; i < count; i++)
		pictures.push_back(params[(string) "pickw_" + i2str(i)]);

	    sort(moods.begin()+1, moods.end());

	    icqcontact::basicinfo bi = c->getbasicinfo();
	    c->setstatus(available);

	    string buf;
	    friendof.clear();
	    while(!(buf = getword(bi.zip)).empty())
		friendof.push_back(buf);

	    if(!params["message"].empty())
		em.store(imnotification(self, _("Message from the server: ") + params["message"]));

	    timer_getfriends = 0;

	} else {
	    face.log(_("+ [lj] login failed: %s"), params["errmsg"].c_str());
	}
    } else if(type == reqPost) {
	if(params["success"] == "OK") {
	    face.log(_("+ [lj] posted successully, the id is %s"), params["itemid"].c_str());
	} else {
	    face.log(_("+ [lj] post error: %s"), params["errmsg"].c_str());
	}

    } else if(type == reqPostComment) {

    } else if(type == reqGetFriends) {
	if(params["success"] == "OK") {
	    journals = vector<string>(1, username);

	    if(conf->getourid(proto).additional["importfriends"] == "1") {
		count = atoi(params["friend_count"].c_str());
	    } else {
		count = 0;
	    }

	    string username, name, birthday, bd;
	    icqcontact::moreinfo mi;
	    icqcontact::basicinfo bi;

	    for(i = 1; i <= count; i++) {
		username = params[(string) "friend_" + i2str(i) + "_user"];
		name = rusconv("uk", params[(string) "friend_" + i2str(i) + "_name"]);
		birthday = params[(string) "friend_" + i2str(i) + "_birthday"];

		bool found = false;

		for(k = 0; k < clist.count && !found; k++) {
		    c = (icqcontact *) clist.at(k);
		    if(c->getdesc().pname == rss) {
			icqcontact::workinfo wi = c->getworkinfo();

			if(isoldfeedurl(wi.homepage, username)) {
			    wi.homepage = getfeedurl(username);
			    c->setworkinfo(wi);
			}

			found = (wi.homepage == getfeedurl(username));
		    }
		}

		if(!found)
		if((c = clist.addnew(imcontact(0, rss), false))) {
		    icqcontact::workinfo wi = c->getworkinfo();
		    wi.homepage = getfeedurl(username);
		    c->setworkinfo(wi);

		    icqcontact::moreinfo mi = c->getmoreinfo();
		    mi.checkfreq = 120;
		    c->setmoreinfo(mi);

		    c->setnick(username + "@lj");
		    c->setdispnick(c->getnick());
		    c->save();
		}

		bi = c->getbasicinfo();
		mi = c->getmoreinfo();
		bi.email = name;

		if(!birthday.empty()) {
		    k = 0;

		    while(!(bd = getrword(birthday, "-")).empty())
		    switch(k++) {
			case 0: mi.birth_day = atoi(bd.c_str()); break;
			case 1: mi.birth_month = atoi(bd.c_str()); break;
			case 2: mi.birth_year = atoi(bd.c_str()); break;
		    }

		}

		c->setmoreinfo(mi);
		c->setbasicinfo(bi);

		if(params[(string) "friend_" + i2str(i) + "_type"] == "community")
		    journals.push_back(username);
	    }

	    count = atoi(params["friendof_count"].c_str());
	    bool foempty = friendof.empty();

	    map<string, string> nfriendof;
	    map<string, string>::const_iterator in;
	    vector<string>::iterator il;
	    char buf[NOTIFBUF];

	    for(i = 1; i <= count; i++) {
		username = params[(string) "friendof_" + i2str(i) + "_user"];
		name = rusconv("uk", params[(string) "friendof_" + i2str(i) + "_name"]);
		nfriendof[username] = name;
	    }

	    for(in = nfriendof.begin(); in != nfriendof.end(); ++in)
	    if(find(friendof.begin(), friendof.end(), in->first) == friendof.end()) {
		friendof.push_back(in->first);

		if(!foempty) {
		    bd = getsiteurl() + "/users/" + in->first;

		    snprintf(buf, NOTIFBUF, _("The user %s (%s) has added you to his/her friend list\n\nJournal address: %s"),
			in->first.c_str(), in->second.c_str(), bd.c_str());

		    em.store(imnotification(self, buf));
		}
	    }

	    for(il = friendof.begin(); il != friendof.end(); ) {
		if(nfriendof.find(*il) == nfriendof.end()) {
		    bd = getsiteurl() + "/users/" + *il;
		    snprintf(buf, NOTIFBUF, _("The user %s has removed you from his/her friend list\n\nJournal address: %s"),
			il->c_str(), bd.c_str());
		    em.store(imnotification(self, buf));
		    friendof.erase(il);
		    il = friendof.begin();
		} else {
		    ++il;
		}
	    }

	    if((c = clist.get(self))) {
		icqcontact::basicinfo bi = c->getbasicinfo();
		vector<string>::const_iterator ifo = friendof.begin();
		bi.zip = "";

		while(ifo != friendof.end()) {
		    bi.zip += *ifo + " ";
		    ++ifo;
		}

		c->setbasicinfo(bi);
	    }
	}

    } else if(type == reqDelFriend) {
	if(params["success"] != "OK") {
	    face.log(_("+ [lj] error deleting friend"));
	} else {
	    face.log(_("+ [lj] the user has been removed from your friend list"));
	}

    } else if(type == reqAddFriend) {
	if(params["success"] != "OK" || !atoi(params["friends_added"].c_str())) {
	    face.log(_("+ [lj] couldn't add friend"));
	} else {
	    face.log(_("+ [lj] %s was added to friends"), params["friend_1_user"].c_str());
	}

    } else if(type == reqLookup && sdest) {
	if(resp.ok() && !content.empty()) {
	    imcontact ic(0, rss);
	    ic.nickname = resp.url;
	    c = new icqcontact(ic);

	    c->setnick(lookfor + "@lj");
	    c->setdispnick(c->getnick());
	    c->excludefromlist();
	    rsshook::parsedocument(resp, c);

	    sdest->additem(conf->getcolor(cp_clist_rss), c, (string) " " + c->getnick());
	    foundguys.push_back(c);
	}

	face.findready();
	face.log(_("+ [lj] user lookup finished"));
	sdest->redraw();
	sdest = 0;

    }
}

string ljhook::getfeedurl(const string &nick) const {
    return getsiteurl() + "/users/" + nick + "/data/rss?auth=digest";
}

/* earlier versions stored these addresses */
bool ljhook::isoldfeedurl(const string &url, const string &nick) const {
    string base = (string) "http://" + conf->getourid(proto).server + "/users/" + nick;
    return url == base + "/rss/" || url == base + "/data/rss?auth=digest";
}

#endif
