/*
*
* centerim rss handling class
* $Id: rsshook.cc,v 1.23 2004/12/24 18:33:07 konst Exp $
*
* Copyright (C) 2003 by Konstantin Klyagin <k@thekonst.net>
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

#ifdef BUILD_RSS

#define PERIOD_CHECK 30

#include "rsshook.h"
#include "icqface.h"
#include "icqcontacts.h"
#include "imlogger.h"
#include "icqconf.h"
#include "eventmanager.h"

rsshook rhook;

rsshook::rsshook(): abstracthook(rss), timer_check(0) {
    fcapabs.insert(hookcapab::optionalpassword);
    fcapabs.insert(hookcapab::ping);
    fcapabs.insert(hookcapab::changeabout);
    fcapabs.insert(hookcapab::nochat);
}

rsshook::~rsshook() {
}

void rsshook::exectimers() {
    int i, lastcheck, freq;
    icqcontact *c;
    time_t tcurrent = time(0);

    if(tcurrent-timer_check > PERIOD_CHECK) {
	for(i = 0; i < clist.count; i++) {
	    c = (icqcontact *) clist.at(i);

	    if(c->getdesc().pname == rss) {
		icqcontact::moreinfo mi = c->getmoreinfo();

		freq = mi.checkfreq;
		lastcheck = mi.checklast;

		if(freq <= 0) {
		    mi.checkfreq = 120;
		    c->setmoreinfo(mi);
		}

		if(tcurrent-lastcheck > freq*60) {
		    ping(c);
		}
	    }
	}

	timer_check = tcurrent;
    }
}

bool rsshook::send(const imevent &ev) {
    if(ev.gettype() == imevent::xml && islivejournal(ev.getcontact()))
	return gethook(livejournal).send(ev);

    return false;
}

void rsshook::main() {
    http.process();
}

void rsshook::getsockets(fd_set &rs, fd_set &ws, fd_set &es, int &hsocket) const {
    int fd = http.getfd();

    if(fd != -1) {
	hsocket = max(hsocket, fd);
	FD_SET(fd, &rs);
    }
}

bool rsshook::isoursocket(fd_set &rs, fd_set &ws, fd_set &es) const {
    int fd = http.getfd();
    return fd != -1 && FD_ISSET(fd, &rs);
}

bool rsshook::online() const {
    return true;
}

bool rsshook::logged() const {
    return false;
}

bool rsshook::isconnecting() const {
    return false;
}

bool rsshook::enabled() const {
    return true;
}

void rsshook::requestinfo(const imcontact &c) {
    ping(c);
}

void rsshook::requestversion(const imcontact &c) {
}

void rsshook::ping(const imcontact &ic) {
    string url;
    icqcontact *c = clist.get(ic);

    if(c) url = c->getworkinfo().homepage;
	else url = ic.nickname;

    if(!url.empty()) {
	httprequest r("GET", url);

	if(islivejournal(ic)) {
	    icqconf::imaccount acc = conf->getourid(livejournal);
	    r.user = acc.nickname;
	    r.password = acc.password;
	}

	r.done = [this](const httpresponse &resp) { fetched(resp); };
	http.submit(r);
    }
}

void rsshook::sendnewuser(const imcontact &ic) {
    gethook(livejournal).sendnewuser(ic);
}

void rsshook::removeuser(const imcontact &ic) {
    gethook(livejournal).removeuser(ic);
}

// ----------------------------------------------------------------------------

void rsshook::fetchRSSParam(string &base, XmlBranch *i, const string &enc,
			    const string &name, const string &attr, const string &title, const string &postfix) {

    XmlLeaf *d = i->getLeaf(name);
    string val;
    int pos, n;

    if(d) {
	val = attr.empty() ? d->getValue() : d->getAttrib(attr);
	if (val.empty()) return;
	val = rushtmlconv("wk", cuthtml(val, chCutBR | chLeaveLinks), false);
	if(!enc.empty()) val = siconv(val, enc, conf->getconvertto(rss));

	pos = 0;

	while((pos = val.find("<br", pos)) != -1 || (pos = val.find("<BR", pos)) != -1) {
	    if((n = val.substr(pos).find(">")) != -1) {
		val.replace(pos, n+1, "\n");
	    }
	    pos++;
	}

	pos = 0;

	while((pos = val.find("<p>", pos)) != -1 || (pos = val.find("<P>", pos)) != -1) {
	    val.replace(pos, 3, "\n\n");
	    pos++;
	}

	base += title + val + postfix;
    }
}

void rsshook::parsedocument(const httpresponse &resp, icqcontact *c) {
    int k;
    icqcontact::basicinfo bi = c->getbasicinfo();
    icqcontact::moreinfo mi = c->getmoreinfo();
    icqcontact::workinfo wi = c->getworkinfo();

    string content = resp.body, enc;

    bi.city = bi.state = bi.lname = "";

    if(!resp.ok() || content.empty()) {
	bi.lname = resp.ok() ? _("couldn't fetch") : resp.describe();

	content = "";
    }

    if(bi.lname.empty())
    if((k = content.find("<?xml")) != -1) {
	string xmlspec = content.substr(k+6);

	if((k = xmlspec.find("?>")) != -1) {
	    xmlspec.erase(k);
	    xmlspec.insert(0, "<x ");
	    xmlspec += "/>";

	    string::iterator ix = xmlspec.begin();
	    unique_ptr<XmlNode> x(XmlNode::parse(ix, xmlspec.end()));
	    XmlLeaf *xx = dynamic_cast<XmlLeaf*>(x.get());

	    enc = xx->getAttrib("encoding");
	    bi.state = enc;
	}
    }

    XmlBranch *rss, *channel, *item;
    rss = channel = item = 0;

    string::iterator is = content.begin();
    unique_ptr<XmlNode> top(XmlNode::parse(is, content.end()));
    bool atom = false;

    if(bi.lname.empty()) {
	if(!top.get()) {
	    if(!content.empty()) bi.lname = _("wrong XML");
	} else {
	    atom = up(top->getTag().substr(0, 4)) == "FEED";
	    if(up(top->getTag().substr(0, 3)) != "RSS" && up(top->getTag().substr(0, 3)) != "RDF" && !atom) {
		if(!content.empty()) bi.lname = _("no <rss> or <feed> tag found");
	    }
	}
    }

    if(bi.lname.empty() && top.get()) {
	rss = dynamic_cast<XmlBranch*>(top.get());

	if(rss == NULL || !rss->exists(atom ? "entry" : "channel")) {
	    if(!content.empty()) bi.lname = _("no <channel> or <entry> tag found");

	} else {
	    bi.city = atom ? "Atom" : top.get()->getAttrib("version");
	    channel = atom ? rss : rss->getBranch("channel");
	    if(!channel) {
		if(!content.empty()) bi.lname = _("wrong <channel> or <feed> tag");
	    }

	}
    }

    vector<string> items;
    vector<string>::iterator ii;
    string text;

    if(bi.lname.empty())
    if(channel) {
	bi.lname = _("success");

	text = ""; rhook.fetchRSSParam(text, channel, enc, "title", "", "");
	if(!text.empty()) bi.fname = text;

	text = ""; rhook.fetchRSSParam(text, channel, enc, "link", atom ? "href" : "", "");
	while((k = text.find_first_of(" \t\r\n")) != -1) text.erase(k, 1);
	if(!text.empty()) mi.homepage = text;

	text = ""; rhook.fetchRSSParam(text, channel, enc, atom ? "subtitle" : "description", "", "");
	if(!text.empty()) c->setabout(text);

	if(!channel->getBranch(atom ? "entry" : "item")) {
	    channel = rss;
	    if(bi.city.empty()) bi.city = "rdf";
	}

	for(k = 0; (item = channel->getBranch(atom ? "entry" : "item", k)); k++) {
	    text = "";

	    rhook.fetchRSSParam(text, item, enc, "title", "", _("Title: "));
	    rhook.fetchRSSParam(text, item, enc, atom ? "updated" : "pubDate", "", _("Published on: "));
	    rhook.fetchRSSParam(text, item, enc, "category", "", _("Category: "));
	    rhook.fetchRSSParam(text, item, enc, "author", "", _("Author: "));
	    text += "\n";
	    rhook.fetchRSSParam(text, item, enc, atom ? "summary" : "description", "", _("Description: "), "\n\n");
	    if (atom) rhook.fetchRSSParam(text, item, enc, "content", "", "", "\n\n");
	    rhook.fetchRSSParam(text, item, enc, "link", atom ? "href" : "", _("Link: "));
	    rhook.fetchRSSParam(text, item, enc, "comments", "", _("Comments: "));

	    items.push_back(text);
	}

	imevent *ev;
	vector<imevent *> events = em.getevents(c->getdesc(), 0);

	if(!events.empty()) {
	    vector<imevent *>::reverse_iterator ei;
	    /* with frequent updates (and not many elements in the feed), the factor 3 might not suffice 
	     * Anyway, for most cases, it should be enough. */
	    int is = min(3*items.size(), events.size());

	    for(ii = items.begin(); ii != items.end(); ++ii) {
		int cnt;

		while((k = ii->find("\r")) != -1) ii->erase(k, 1);

		for (ei=events.rbegin(), cnt=is; cnt != 0 && ei < events.rend(); --cnt, ++ei ) {
		    if ((ev = dynamic_cast<immessage*>(*ei))) {
			string evtext = ev->gettext();

			while((k = evtext.find("\r")) != -1) evtext.erase(k, 1);

			if(*ii == evtext) {
			    --ii;
			    items.erase(ii+1, ii+2);
			    break;
			}
		    }
		}
	    }
	}

	while(!events.empty()) {
	    delete events.back();
	    events.pop_back();
	}
    }

    if(c->inlist() && c->getdesc() != contactroot) {
	if(!items.empty()) {
	    vector<string>::reverse_iterator ir;

	    for(ir = items.rbegin(); ir != items.rend(); ++ir)
		em.store(immessage(c->getdesc(), imevent::incoming, *ir));
	}
    } else {
	string bfeed = resp.url;
	getrword(bfeed, "/");
	c->setnick(getrword(bfeed, "/"));
	wi.homepage = resp.url;
    }

    mi.checklast = timer_current;

    c->setbasicinfo(bi);
    c->setmoreinfo(mi);
    c->setworkinfo(wi);
}

void rsshook::fetched(const httpresponse &resp) {
    int i;
    icqcontact *c;
    bool found;

    for(i = 0, found = false; i < clist.count && !found; i++) {
	c = (icqcontact *) clist.at(i);

	found = c->getdesc().pname == rss &&
	    c->getworkinfo().homepage == resp.url;
    }

    if(!found) c = clist.get(contactroot);

    parsedocument(resp, c);
}

#endif

/*
 * Local variables:
 * eval: (c-set-style "cc-mode")
 * eval: (setq-default indent-tabs-mode t)
 * End:
 */
