/*
*
* centerim Signal protocol handling class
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

#include "signalhook.h"

#ifdef BUILD_SIGNAL

#include "eventmanager.h"
#include "icqcontacts.h"
#include "icqface.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>

#define DEFAULT_PROGRAM "signal-cli"
#define MAX_LINE        (32*1024*1024)
#define OBJECT_CHAR     "\xEF\xBF\xBC"  /* stands for a mention in a text */

signalhook sghook;

signalhook::signalhook(): nethook(signalim),
    pid(0), infd(-1), outfd(-1), errfd(-1), counter(0), sending(false)
{
    fcapabs.insert(hookcapab::optionalpassword);
    fcapabs.insert(hookcapab::nopassword);
    fcapabs.insert(hookcapab::conferencing);
}

signalhook::~signalhook() {
    stop();
}

vector<accountparam> signalhook::getaccountparams() const {
    vector<accountparam> r;
    r.push_back(accountparam("program", _("signal-cli program (optional)")));
    r.push_back(accountparam("receipts", _("Send read receipts (yes/no)")));
    return r;
}

// -- the program -------------------------------------------------------------

bool signalhook::start() {
    collect();

    string program = getparam("program"), account = conf->getourid(proto).nickname;
    int in[2] = { -1, -1 }, out[2] = { -1, -1 }, err[2] = { -1, -1 };

    if(program.empty()) program = DEFAULT_PROGRAM;

    if(pipe(in) || pipe(out) || pipe(err)) {
	int *all[] = { in, out, err };
	for(int i = 0; i < 3; i++)
	    for(int k = 0; k < 2; k++)
		if(all[i][k] != -1) close(all[i][k]);
	return false;
    }

    /* what the child needs is prepared before the fork, there are threads */
    const char *argv[] = { program.c_str(), "-a", account.c_str(), "jsonRpc", "--ignore-stories", 0 };
    int maxfd = sysconf(_SC_OPEN_MAX);
    if(maxfd < 0 || maxfd > 65536) maxfd = 65536;

    pid = fork();

    if(!pid) {
	sigset_t none;

	setpgid(0, 0);
	dup2(in[0], STDIN_FILENO);
	dup2(out[1], STDOUT_FILENO);
	dup2(err[1], STDERR_FILENO);
	for(int i = 3; i < maxfd; i++) close(i);

	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, 0);
	signal(SIGPIPE, SIG_DFL);

	execvp(argv[0], (char **) argv);

	const char *reason = strerror(errno);
	if(write(STDERR_FILENO, argv[0], strlen(argv[0])) < 0 || write(STDERR_FILENO, ": ", 2) < 0 ||
	    write(STDERR_FILENO, reason, strlen(reason)) < 0) { }
	_exit(127);
    }

    close(in[0]);
    close(out[1]);
    close(err[1]);

    infd = in[1];
    outfd = out[0];
    errfd = err[0];

    int fds[] = { infd, outfd, errfd };
    for(int i = 0; i < 3; i++) {
	fcntl(fds[i], F_SETFL, fcntl(fds[i], F_GETFL) | O_NONBLOCK);
	fcntl(fds[i], F_SETFD, FD_CLOEXEC);
    }

    inbuf = outbuf = errbuf = lasterror = "";

    if(pid < 0) {
	stop();
	return false;
    }

    return true;
}

void signalhook::stop() {
    if(infd != -1) close(infd);
    if(outfd != -1) close(outfd);
    if(errfd != -1) close(errfd);
    infd = outfd = errfd = -1;

    if(pid > 0) {
	kill(pid, SIGTERM);
	ending.push_back(pid);
    }

    pid = 0;
    collect();
}

/* leave no zombies behind. it takes a while until the program has ended */
void signalhook::collect() {
    for(vector<pid_t>::iterator i = ending.begin(); i != ending.end(); )
	if(waitpid(*i, 0, WNOHANG)) i = ending.erase(i); else ++i;
}

void signalhook::exited() {
    string reason = lasterror.empty() ? _("signal-cli has ended") : fromutf(lasterror);

    if(flogged) {
	lost(reason);
    } else {
	logline(reason);
	refused(_("signal-cli has to be installed and linked, see the README"));
    }
}

void signalhook::readerrors() {
    char buf[4096];
    ssize_t n;
    string::size_type pos;

    while((n = read(errfd, buf, sizeof(buf))) > 0) errbuf.append(buf, n);

    if(!n) {
	if(!errbuf.empty()) lasterror = errbuf;
	close(errfd);
	errfd = -1;
    }

    while((pos = errbuf.find('\n')) != string::npos) {
	string line = errbuf.substr(0, pos);
	errbuf.erase(0, pos+1);
	if(!line.empty()) lasterror = line;
	if(conf->getdebug()) logline(fromutf(line));
    }

    if(errbuf.size() > 65536) errbuf = "";
}

void signalhook::readoutput() {
    static char buf[65536];
    ssize_t n = 0;
    string::size_type pos;

    while(outfd != -1 && (n = read(outfd, buf, sizeof(buf))) > 0) {
	outbuf.append(buf, n);

	while((pos = outbuf.find('\n')) != string::npos) {
	    string line = outbuf.substr(0, pos);
	    outbuf.erase(0, pos+1);
	    if(!line.empty()) got(jparse(line));
	    if(outfd == -1) return;
	}

	if(outbuf.size() > MAX_LINE) outbuf = "";
    }

    if(!n || (n < 0 && errno != EAGAIN && errno != EINTR)) {
	if(errfd != -1) readerrors();
	exited();
    }
}

void signalhook::writeinput() {
    while(infd != -1 && !inbuf.empty()) {
	ssize_t n = write(infd, inbuf.c_str(), inbuf.size());
	if(n <= 0) break;
	inbuf.erase(0, n);
    }
}

void signalhook::getsockets(fd_set &rfds, fd_set &wfds, fd_set &efds, int &hsocket) const {
    nethook::getsockets(rfds, wfds, efds, hsocket);

    if(outfd != -1) FD_SET(outfd, &rfds);
    if(errfd != -1) FD_SET(errfd, &rfds);
    if(infd != -1 && !inbuf.empty()) FD_SET(infd, &wfds);
    hsocket = max(hsocket, max(infd, max(outfd, errfd)));
}

bool signalhook::isoursocket(fd_set &rfds, fd_set &wfds, fd_set &efds) const {
    return nethook::isoursocket(rfds, wfds, efds)
	|| (outfd != -1 && FD_ISSET(outfd, &rfds))
	|| (errfd != -1 && FD_ISSET(errfd, &rfds))
	|| (infd != -1 && FD_ISSET(infd, &wfds));
}

void signalhook::main() {
    nethook::main();
    writeinput();
    if(errfd != -1) readerrors();
    if(outfd != -1) readoutput();
}

void signalhook::request(const string &method, const json &params, answer done) {
    string id = std::to_string(++counter);
    json j = { { "jsonrpc", "2.0" }, { "method", method }, { "id", id } };

    if(!params.is_null()) j["params"] = params;
    answers[id] = done;

    inbuf += jdump(j) + "\n";
    writeinput();
}

void signalhook::got(const json &j) {
    if(jstr(j, {"method"}) == "receive") {
	const json &e = jget(j, {"params", "envelope"});
	gotenvelope(e.is_object() ? e : jget(j, {"params", "result", "envelope"}));
	return;
    }

    map<string, answer>::iterator i = answers.find(jstr(j, {"id"}));

    if(i != answers.end()) {
	answer done = i->second;
	answers.erase(i);
	if(done) done(j);
    } else if(jget(j, {"error"}).is_object()) {
	logline(fromutf(jstr(j, {"error", "message"})));
    }
}

// -- logging in --------------------------------------------------------------

void signalhook::connect() {
    log(logConnecting);

    stop();
    fonline = true;
    flogged = sending = false;
    answers.clear();
    http.start();

    if(!start()) {
	lost(string(_("cannot start signal-cli: ")) + strerror(errno));
	return;
    }

    /* the first answer tells that the program is up and the account works */
    getcontacts();
}

void signalhook::cutoff() {
    writeinput();
    stop();
    sending = false;
    answers.clear();
}

void signalhook::getcontacts() {
    request("listContacts", json(), [this](const json &j) {
	const json &lst = jget(j, {"result"});

	if(jget(j, {"error"}).is_object()) {
	    logline(fromutf(jstr(j, {"error", "message"})));
	    if(!flogged) refused(_("signal-cli has to be installed and linked, see the README"));
	    return;
	}

	bool first = !flogged;
	if(first) loggedin();

	if(lst.is_array())
	for(json::const_iterator i = lst.begin(); i != lst.end(); ++i) {
	    string id = person(jstr(*i, {"number"}), jstr(*i, {"uuid"}));
	    string name = jstr(*i, {"nickName"});

	    if(name.empty()) name = jstr(*i, {"name"});
	    if(name.empty()) name = leadcut(trailcut(jstr(*i, {"profile", "givenName"}) + " " + jstr(*i, {"profile", "familyName"})));
	    if(name.empty()) name = jstr(*i, {"username"});

	    if(id.empty() || jbool(*i, {"isBlocked"})) continue;
	    if(!name.empty()) names[id] = name;

	    /* the list also has people only known from groups */
	    if(!jstr(*i, {"name"}).empty() || !jstr(*i, {"nickName"}).empty() || find(id)) {
		obtain(id, name);
		rename(id, name);
	    }
	}

	if(first) {
	    /* there is no presence, all that counts is that they can be written to */
	    for(int i = 0; i < clist.count; i++) {
		icqcontact *c = (icqcontact *) clist.at(i);
		if(c->getdesc().pname == proto && !ischannel(c)) c->setstatus(available, false);
	    }

	    getgroups();
	    deliver();
	}
    });
}

void signalhook::getgroups() {
    request("listGroups", json(), [this](const json &j) { gotgroups(jget(j, {"result"})); });
}

void signalhook::gotgroups(const json &lst) {
    if(!lst.is_array()) return;

    for(json::const_iterator i = lst.begin(); i != lst.end(); ++i) {
	string id = jstr(*i, {"id"});
	const json &m = jget(*i, {"members"});

	if(id.empty()) continue;

	group &g = groups[id];
	g.name = jstr(*i, {"name"});
	g.member = jbool(*i, {"isMember"}, true);
	g.members.clear();

	if(m.is_array())
	for(json::const_iterator k = m.begin(); k != m.end(); ++k)
	    g.members.push_back(person(jstr(*k, {"number"}), jstr(*k, {"uuid"})));

	if(g.member && !jbool(*i, {"isBlocked"})) {
	    obtain("#" + id, g.name);
	    rename("#" + id, g.name);
	    setcontactstatus("#" + id, available);
	} else {
	    setcontactstatus("#" + id, offline);
	}
    }
}

// -- people ------------------------------------------------------------------

string signalhook::person(const string &number, const string &uuid) {
    if(!number.empty()) {
	if(!uuid.empty()) numbers[uuid] = number;
	return number;
    }

    map<string, string>::const_iterator i = numbers.find(uuid);
    return i == numbers.end() ? uuid : i->second;
}

string signalhook::personname(const string &id) const {
    map<string, string>::const_iterator i = names.find(id);
    return i == names.end() || i->second.empty() ? id : i->second;
}

// -- receiving ---------------------------------------------------------------

void signalhook::gotenvelope(const json &e) {
    string sender = person(jstr(e, {"sourceNumber"}), jstr(e, {"sourceUuid"})), name = jstr(e, {"sourceName"});

    if(sender.empty()) sender = jstr(e, {"source"});
    if(sender.empty()) return;

    if(!name.empty() && names[sender] != name) {
	if(names[sender].empty()) rename(sender, name);
	names[sender] = name;
    }

    if(jget(e, {"dataMessage"}).is_object()) {
	gotdata(sender, jget(e, {"dataMessage"}), e, false);

    } else if(jget(e, {"editMessage", "dataMessage"}).is_object()) {
	gotdata(sender, jget(e, {"editMessage", "dataMessage"}), e, true);

    } else if(jget(e, {"syncMessage", "sentMessage"}).is_object()) {
	/* written on the phone or another device */
	const json &s = jget(e, {"syncMessage", "sentMessage"});
	const json &d = jget(s, {"editMessage", "dataMessage"}).is_object() ? jget(s, {"editMessage", "dataMessage"}) : s;
	string gid = jstr(d, {"groupInfo", "groupId"});
	string to = person(jstr(s, {"destinationNumber"}), jstr(s, {"destinationUuid"})), text = describe(d);

	if(to.empty()) to = jstr(s, {"destination"});
	if(!gid.empty()) to = "#" + gid;
	if(to.empty() || text.empty()) return;

	obtain(to, gid.empty() ? personname(to) : groups[gid].name);
	setcontactstatus(to, available);
	received(to, (&d == &s ? "" : string(_("[edited] "))) + text, jint(s, {"timestamp"})/1000, true);

    } else if(jget(e, {"callMessage", "offerMessage"}).is_object()) {
	obtain(sender, personname(sender));
	notify(sender, _("is calling you. CenterIM cannot take calls, use your phone."));
    }
}

void signalhook::gotdata(const string &sender, const json &d, const json &envelope, bool edited) {
    string gid = jstr(d, {"groupInfo", "groupId"}), text = describe(d), contact = sender;
    long long ts = jint(d, {"timestamp"}, jint(envelope, {"timestamp"}));

    if(!gid.empty()) {
	contact = "#" + gid;

	if(!groups.count(gid) || jstr(d, {"groupInfo", "type"}) == "UPDATE") {
	    string name = jstr(d, {"groupInfo", "groupName"});
	    if(name.empty()) name = jstr(d, {"groupInfo", "name"});
	    if(!name.empty()) groups[gid].name = name;
	    getgroups();
	}
    }

    if(text.empty()) return;

    obtain(contact, gid.empty() ? personname(sender) : groups[gid].name);
    setcontactstatus(contact, available);

    if(edited) text = _("[edited] ") + text;
    if(!gid.empty()) text = personname(sender) + ": " + text;

    received(contact, text, ts/1000);

    /* the receipts name every single message */
    string &marks = unseen[contact];
    marks += (marks.empty() ? "" : " ") + sender + ":" + std::to_string(ts);
}

string signalhook::describe(const json &d) const {
    string text = jstr(d, {"message"});
    const json &mentions = jget(d, {"mentions"}), &files = jget(d, {"attachments"});
    json::const_iterator i;
    string::size_type pos = 0;

    if(mentions.is_array())
    for(i = mentions.begin(); i != mentions.end(); ++i) {
	string name = jstr(*i, {"name"});
	if(name.empty()) name = jstr(*i, {"number"});
	if((pos = text.find(OBJECT_CHAR, pos)) == string::npos) break;
	text.replace(pos, strlen(OBJECT_CHAR), "@" + name);
    }

    if(jget(d, {"reaction"}).is_object()) {
	if(jbool(d, {"reaction", "isRemove"})) return "";
	return string(_("[reaction] ")) + jstr(d, {"reaction", "emoji"});
    }

    if(jget(d, {"remoteDelete"}).is_object()) return _("[a message was deleted]");
    if(jget(d, {"sticker"}).is_object() && text.empty()) return _("[sticker]");

    if(files.is_array())
    for(i = files.begin(); i != files.end(); ++i) {
	string name = jstr(*i, {"filename"}), id = jstr(*i, {"id"});
	const char *data = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
	string dir = data && *data ? string(data) : string(home ? home : "") + "/.local/share";

	text += (text.empty() ? "" : "\n") + string("[") + _("file") + "] " + (name.empty() ? jstr(*i, {"contentType"}) : name);
	if(!id.empty()) text += "\n" + dir + "/signal-cli/attachments/" + id;
    }

    if(!text.empty() && jget(d, {"quote"}).is_object() && !jstr(d, {"quote", "text"}).empty())
	text = "> " + jstr(d, {"quote", "text"}) + "\n" + text;

    return text;
}

void signalhook::markread(const string &id, const string &mark) {
    string choice = lo(getparam("receipts")), marks = mark, m;
    map<string, json> bysender;

    if(choice.empty() || (choice[0] != 'y' && choice[0] != '1')) return;

    while(!(m = getword(marks)).empty()) {
	string::size_type pos = m.rfind(':');
	if(pos == string::npos) continue;
	json &lst = bysender[m.substr(0, pos)];
	lst.push_back(strtoll(m.c_str()+pos+1, 0, 10));
    }

    for(map<string, json>::const_iterator i = bysender.begin(); i != bysender.end(); ++i)
	request("sendReceipt", { { "recipient", i->first }, { "targetTimestamp", i->second }, { "type", "read" } });
}

// -- sending -----------------------------------------------------------------

json signalhook::target(const string &contact) const {
    json p;

    if(contact[0] == '#') p["groupId"] = contact.substr(1); else
	p["recipient"] = json::array({ contact });

    return p;
}

bool signalhook::send(const imevent &ev) {
    outgoing o;

    if(!logged() || (ev.gettype() != imevent::message && ev.gettype() != imevent::url)) return false;

    o.contact = nicktoid(ev.getcontact().nickname);
    o.text = toutf(ev.gettext());
    o.params = target(o.contact);
    o.params["message"] = o.text;
    o.ev = ev.getevent();

    outbox.push_back(o);
    if(!sending) deliver();
    return true;
}

/* one at a time, so that they arrive in the right order */
void signalhook::deliver() {
    if(outbox.empty() || !logged()) return;

    sending = true;

    request("send", outbox.front().params, [this](const json &j) {
	const json &results = jget(j, {"result", "results"});
	string reason = jstr(j, {"error", "message"});

	sending = false;
	if(outbox.empty()) return;
	outgoing o = outbox.front();
	outbox.pop_front();

	/* for a group it is enough if somebody got it */
	if(reason.empty() && results.is_array() && !results.empty()) {
	    bool any = false;
	    for(json::const_iterator i = results.begin(); i != results.end(); ++i)
		if(jstr(*i, {"type"}) == "SUCCESS") any = true; else reason = jstr(*i, {"type"});
	    if(any) reason = "";
	}

	if(!reason.empty())
	    notify(o.contact, string(_("The message was NOT delivered: ")) + reason + "\n\n" + o.text);

	delete o.ev;
	deliver();
    });
}

void signalhook::postponeall() {
    for(deque<outgoing>::iterator i = outbox.begin(); i != outbox.end(); ++i) {
	em.postpone(*i->ev);
	delete i->ev;
    }

    outbox.clear();
}

// -- the contact list --------------------------------------------------------

void signalhook::sendnewuser(const imcontact &ic) {
    string id = nicktoid(ic.nickname);

    if(internal || !logged()) return;

    if(id[0] == '#') {
	if(groups.count(id.substr(1)) && groups[id.substr(1)].member) return;

	if(id.find("signal.group/") != string::npos) {
	    request("joinGroup", { { "uri", id.substr(1) } }, [this, id](const json &j) {
		if(jget(j, {"error"}).is_object()) {
		    logline(fromutf(jstr(j, {"error", "message"})));
		} else {
		    internalchange guard(*this);
		    icqcontact *c = find(id);
		    if(c) clist.remove(c->getdesc());
		    getgroups();
		}
	    });
	} else {
	    logline(_("a group can only be joined by its https://signal.group/ link"));
	    setcontactstatus(id, offline);
	}
	return;
    }

    setcontactstatus(id, available);

    if(id[0] == '+')
    request("getUserStatus", { { "recipient", json::array({ id }) } }, [this, id](const json &j) {
	const json &r = jget(j, {"result"});

	if(r.is_array() && !r.empty() && !jbool(r[0], {"isRegistered"})) {
	    logline(fromutf(id) + " " + _("does not use Signal"));
	    setcontactstatus(id, offline);
	}
    });
}

void signalhook::removeuser(const imcontact &ic) {
    string id = nicktoid(ic.nickname);

    if(internal || !logged() || id[0] != '#' || !groups.count(id.substr(1))) return;

    groups[id.substr(1)].member = false;
    request("quitGroup", { { "groupId", id.substr(1) } }, [this](const json &j) {
	if(jget(j, {"error"}).is_object()) logline(fromutf(jstr(j, {"error", "message"})));
    });
}

void signalhook::requestinfo(const imcontact &ic) {
    string id = nicktoid(ic.nickname);
    icqcontact *c = find(id);

    if(!logged() || id[0] == '#') return;
    if(!c) c = clist.get(contactroot);

    icqcontact::basicinfo bi = c->getbasicinfo();
    bi.fname = fromutf(names[id]);
    if(id[0] == '+') bi.cellular = id;
    c->setbasicinfo(bi);
    c->setnick(fromutf(personname(id)));
}

void signalhook::lookup(const imsearchparams &params, verticalmenu &dest) {
    vector<pair<string, string> > lst;

    searchdest = &dest;
    clearfound();

    if(!params.room.empty()) {
	const vector<string> &m = groups[nicktoid(params.room).substr(1)].members;
	for(vector<string>::const_iterator i = m.begin(); i != m.end(); ++i)
	    lst.push_back(make_pair(*i, personname(*i)));

    } else {
	string what = toutf(params.nick);

	if(what[0] == '+') lst.push_back(make_pair(what, personname(what)));

	for(map<string, string>::const_iterator i = names.begin(); i != names.end(); ++i)
	    if(i->first != what && lo(i->second).find(lo(what)) != string::npos)
		lst.push_back(make_pair(i->first, i->second));
    }

    showfound(lst, !params.room.empty());
}

void signalhook::ouridchanged(const icqconf::imaccount &ia) {
    if(!ia.empty() && !fonline && manualstatus == offline && conf->getstatus(proto) != offline)
	setstatus(conf->getstatus(proto));
}

#endif
