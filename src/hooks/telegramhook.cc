/*
*
* centerim Telegram protocol handling class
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

#include "telegramhook.h"

#ifdef BUILD_TELEGRAM

#include "eventmanager.h"
#include "icqcontacts.h"
#include "icqface.h"

#include <dlfcn.h>
#include <ftw.h>

#define PERIOD_SAVE     60
#define CLOSE_WAIT      5       /* seconds the library gets to finish its work */
#define MAX_CATCHUP     100     /* missed messages to fetch for a chat */
#define MAX_SHOWN       5000

telegramhook tghook;

telegramhook::telegramhook(): nethook(telegram),
    library(0), td_create_client_id(0), td_send(0), td_receive(0), td_execute(0),
    stopping(false), client(0), closed(true), waiting(false), counter(0), myid(0),
    firstlogin(true), statechanged(false), timer_save(0), unanswered(0)
{
    fcapabs.insert(hookcapab::optionalpassword);
    fcapabs.insert(hookcapab::conferencing);
}

telegramhook::~telegramhook() {
    shutdown();
}

vector<accountparam> telegramhook::getaccountparams() const {
    vector<accountparam> r;
    r.push_back(accountparam("code", _("Login code")));
    r.push_back(accountparam("apiid", _("API ID (from my.telegram.org)")));
    r.push_back(accountparam("apihash", _("API hash (from my.telegram.org)"), true));
    r.push_back(accountparam("library", _("TDLib library file (optional)")));
    return r;
}

// -- the library -------------------------------------------------------------

bool telegramhook::loadlibrary() {
    static const char *defaults[] = {
#ifdef __APPLE__
	"libtdjson.dylib",
#endif
	"libtdjson.so", "/usr/local/lib/libtdjson.so", 0
    };

    if(library) return true;

    string own = getparam("library"), error;

    if(!own.empty()) {
	library = dlopen(own.c_str(), RTLD_NOW | RTLD_LOCAL);
	if(!library) error = dlerror();
    } else {
	for(int i = 0; defaults[i] && !library; i++) {
	    library = dlopen(defaults[i], RTLD_NOW | RTLD_LOCAL);
	    if(!library && error.empty()) error = dlerror();
	}
    }

    if(!library) {
	logline(error);
	return false;
    }

    *(void **) &td_create_client_id = dlsym(library, "td_create_client_id");
    *(void **) &td_send = dlsym(library, "td_send");
    *(void **) &td_receive = dlsym(library, "td_receive");
    *(void **) &td_execute = dlsym(library, "td_execute");

    if(!td_create_client_id || !td_send || !td_receive || !td_execute) {
	logline(_("this version of TDLib is too old"));
	dlclose(library);
	library = 0;
	return false;
    }

    /* its log would go right over the screen */
    td_execute("{\"@type\":\"setLogStream\",\"log_stream\":{\"@type\":\"logStreamEmpty\"}}");
    td_execute("{\"@type\":\"setLogVerbosityLevel\",\"new_verbosity_level\":0}");
    return true;
}

/* The receiver thread. The library wants to be asked from a single thread
 * all the time, for all the clients there ever were. */
void telegramhook::receive() {
    while(!stopping) {
	const char *r = td_receive(30.0);

	if(r) {
	    string text = r;
	    http.post([this, text]() { got(jparse(text)); });
	}
    }
}

void telegramhook::request(json j, answer done) {
    if(!client) return;

    if(done) {
	string id = std::to_string(++counter);
	j["@extra"] = id;
	answers[id] = done;
    }

    td_send(client, jdump(j).c_str());
}

void telegramhook::got(const json &j) {
    string type = jstr(j, {"@type"}), extra = jstr(j, {"@extra"});

    /* something from a client that is already closed */
    if(jint(j, {"@client_id"}) != client) return;

    if(!extra.empty()) {
	map<string, answer>::iterator i = answers.find(extra);

	if(i != answers.end()) {
	    answer done = i->second;
	    answers.erase(i);
	    done(j);
	}
	return;
    }

    if(type == "updateAuthorizationState") {
	gotauthorization(jget(j, {"authorization_state"}));

    } else if(closed) {
	return;

    } else if(type == "updateNewChat") {
	gotchat(jget(j, {"chat"}));

    } else if(type == "updateChatTitle") {
	long long id = jint(j, {"chat_id"});
	chats[id].title = jstr(j, {"title"});
	rename(contactof(id), chats[id].title);

    } else if(type == "updateChatPosition") {
	gotpositions(jint(j, {"chat_id"}), json::array({ jget(j, {"position"}) }));

    } else if(type == "updateChatLastMessage") {
	long long id = jint(j, {"chat_id"});
	chats[id].last = max(chats[id].last, jint(j, {"last_message", "id"}));
	gotpositions(id, jget(j, {"positions"}));

    } else if(type == "updateChatReadInbox") {
	long long id = jint(j, {"chat_id"});
	chats[id].unread = jint(j, {"unread_count"});

    } else if(type == "updateUser") {
	gotuser(jget(j, {"user"}));

    } else if(type == "updateUserStatus") {
	gotuserstatus(jint(j, {"user_id"}), jget(j, {"status"}));

    } else if(type == "updateNewMessage") {
	gotmessage(jget(j, {"message"}));

    } else if(type == "updateMessageContent") {
	gotedited(j);

    } else if(type == "updateMessageSendSucceeded") {
	long long id = jint(j, {"message", "chat_id"});
	unconfirmed.erase(make_pair(id, jint(j, {"old_message_id"})));
	newest[id] = max(newest[id], jint(j, {"message", "id"}));
	statechanged = true;

    } else if(type == "updateMessageSendFailed") {
	long long id = jint(j, {"message", "chat_id"});
	bool service;

	unconfirmed.erase(make_pair(id, jint(j, {"old_message_id"})));
	list(id);
	notify(contactof(id), string(_("The message was NOT delivered: ")) + jstr(j, {"error", "message"}) + "\n\n" +
	    describe(jget(j, {"message", "content"}), service));

    } else if(type == "updateOption" && jstr(j, {"name"}) == "my_id") {
	myid = jint(j, {"value", "value"});
    }
}

// -- what is remembered between the sessions ---------------------------------

string telegramhook::statefile() const {
    return conf->getconfigfname("telegram-state");
}

/* the underscore keeps it from being taken for a contact */
string telegramhook::datadir() const {
    return conf->getconfigfname("_telegram");
}

void telegramhook::loadstate() {
    ifstream f(statefile().c_str());
    stringstream buf;

    shownupto.clear();
    newest.clear();
    shown.clear();
    firstlogin = true;
    statechanged = false;

    if(!f.is_open()) return;
    buf << f.rdbuf();
    json j = jparse(buf.str());

    if(jint(j, {"account"}) != myid) return;
    firstlogin = false;

    const json &js = jget(j, {"shown"});
    if(js.is_object())
    for(json::const_iterator i = js.begin(); i != js.end(); ++i)
	if(i->is_number_integer()) shownupto[strtoll(i.key().c_str(), 0, 10)] = i->get<long long>();

    newest = shownupto;
}

void telegramhook::savestate() {
    json j;

    j["account"] = myid;
    j["shown"] = json::object();

    for(map<long long, long long>::const_iterator i = newest.begin(); i != newest.end(); ++i)
	if(i->second) j["shown"][std::to_string(i->first)] = i->second;

    string fname = statefile(), tname = fname + ".tmp";
    ofstream f(tname.c_str());

    if(f.is_open()) {
	f << jdump(j);
	f.close();
	if(f.good()) ::rename(tname.c_str(), fname.c_str());
    }

    statechanged = false;
    timer_save = timer_current;
}

// -- logging in --------------------------------------------------------------

void telegramhook::connect() {
    icqconf::imaccount acc = conf->getourid(proto);

    log(logConnecting);

    fonline = true;
    flogged = waiting = false;

    if(atol(acc.additional["apiid"].c_str()) <= 0 || acc.additional["apihash"].empty()) {
	refused(_("API ID and hash are missing, see https://my.telegram.org"));
	return;
    }

    if(!loadlibrary()) {
	refused(_("the TDLib library is needed, see the README"));
	return;
    }

    http.start();

    answers.clear();
    chats.clear();
    users.clear();
    statuses.clear();
    unconfirmed.clear();
    unanswered = 0;
    myid = 0;
    authstate = "";

    client = td_create_client_id();
    closed = false;

    /* a client comes to life with the first request */
    request({ { "@type", "getOption" }, { "name", "version" } });

    if(!receiver.joinable()) {
	sigset_t all, old;

	stopping = false;
	sigfillset(&all);
	pthread_sigmask(SIG_BLOCK, &all, &old);
	receiver = std::thread([this]() { receive(); });
	pthread_sigmask(SIG_SETMASK, &old, 0);
    }
}

void telegramhook::gotauthorization(const json &state) {
    icqconf::imaccount acc = conf->getourid(proto);

    authstate = jstr(state, {"@type"});

    if(authstate == "authorizationStateWaitTdlibParameters") {
	json j;

	mkdir(datadir().c_str(), S_IRWXU);

	j["@type"] = "setTdlibParameters";
	j["database_directory"] = datadir();
	j["use_file_database"] = false;
	j["use_chat_info_database"] = true;
	j["use_message_database"] = true;
	j["use_secret_chats"] = false;
	j["api_id"] = atol(acc.additional["apiid"].c_str());
	j["api_hash"] = acc.additional["apihash"];
	j["system_language_code"] = "en";
	j["device_model"] = "CenterIM";
	j["application_version"] = VERSION;

	request(j, [this](const json &r) {
	    if(jstr(r, {"@type"}) == "error")
		refused(string(_("login failed: ")) + jstr(r, {"message"}));
	});

    } else if(authstate == "authorizationStateWaitPhoneNumber") {
	string phone = acc.nickname;
	string::size_type pos;

	while((pos = phone.find_first_not_of("0123456789")) != string::npos) phone.erase(pos, 1);

	if(phone.empty()) {
	    refused(_("the login has to be your phone number with the country code"));
	    return;
	}

	request({ { "@type", "setAuthenticationPhoneNumber" }, { "phone_number", phone } }, [this](const json &r) {
	    if(jstr(r, {"@type"}) == "error")
		refused(string(_("login failed: ")) + jstr(r, {"message"}));
	});

    } else if(authstate == "authorizationStateWaitCode" || authstate == "authorizationStateWaitPassword") {
	authorize();

    } else if(authstate == "authorizationStateWaitRegistration") {
	refused(_("this phone number has no Telegram account"));

    } else if(authstate == "authorizationStateWaitEmailAddress" || authstate == "authorizationStateWaitEmailCode"
    || authstate == "authorizationStateWaitPremiumPurchase" || authstate == "authorizationStateWaitOtherDeviceConfirmation") {
	refused(_("please log in with the official application first"));

    } else if(authstate == "authorizationStateReady") {
	waiting = false;
	ready();

    } else if(authstate == "authorizationStateLoggingOut") {
	logline(_("the session was ended from another device"));

    } else if(authstate == "authorizationStateClosed") {
	closed = true;
	client = 0;
	if(fonline) lost(_("connection lost"));
    }
}

/* Pass on the login code or the password of the two-step verification. */
void telegramhook::authorize() {
    icqconf::imaccount acc = conf->getourid(proto);
    bool code = authstate == "authorizationStateWaitCode";
    string val = code ? acc.additional["code"] : acc.password;

    if(val.empty()) {
	waiting = true;
	logline(code ?
	    _("login code sent, enter it under \"Accounts\"") :
	    _("password needed, enter it under \"Accounts\""));
	return;
    }

    /* it is good for only one attempt */
    if(code) setparam("code", "");
    waiting = true;

    json j;
    j["@type"] = code ? "checkAuthenticationCode" : "checkAuthenticationPassword";
    j[code ? "code" : "password"] = toutf(val);

    request(j, [this, code](const json &r) {
	if(jstr(r, {"@type"}) == "error")
	    logline(string(code ? _("the login code was not accepted: ") : _("the password was not accepted: ")) + jstr(r, {"message"}));
    });
}

void telegramhook::ready() {
    request({ { "@type", "getMe" } }, [this](const json &me) {
	myid = jint(me, {"id"});
	loadstate();
	loggedin();

	for(map<long long, chat>::iterator i = chats.begin(); i != chats.end(); ++i)
	    if(i->second.listed) list(i->first);

	/* the chats come as updates. an error only means that there are no more */
	request({ { "@type", "loadChats" }, { "chat_list", { { "@type", "chatListMain" } } }, { "limit", 200 } },
	    [this](const json &) {
		for(map<long long, chat>::iterator i = chats.begin(); i != chats.end(); ++i)
		    if(i->second.listed) catchup(i->first);

		firstlogin = false;
		statechanged = true;
	    });
    });
}

/* The library only passes on what arrives while it runs, and in big groups
 * not even all of that. Fetch the unread messages that were missed. */
void telegramhook::catchup(long long id) {
    chat &c = chats[id];

    if(firstlogin || !shownupto.count(id)) {
	/* nothing is known about it, start from now */
	if(!shownupto.count(id)) shownupto[id] = c.unread && !firstlogin ? 0 : c.last;
	if(firstlogin) {
	    newest[id] = max(newest[id], c.last);
	    return;
	}
    }

    if(!c.unread || c.last <= shownupto[id]) return;

    request({ { "@type", "getChatHistory" }, { "chat_id", id }, { "from_message_id", 0 }, { "offset", 0 },
	{ "limit", min(c.unread, (long long) MAX_CATCHUP) }, { "only_local", false } },
	[this](const json &r) {
	    const json &m = jget(r, {"messages"});
	    if(m.is_array())
	    for(json::const_reverse_iterator i = m.rbegin(); i != m.rend(); ++i)
		gotmessage(*i, true);
	});
}

void telegramhook::cutoff() {
    waiting = false;
    if(flogged) savestate();

    if(client && !closed) {
	time_t end = time(0) + CLOSE_WAIT;
	bool wason = fonline;

	request({ { "@type", "close" } });

	/* its database must be closed properly, or it takes damage */
	fonline = false;
	while(!closed && time(0) < end) {
	    fd_set r;
	    struct timeval tv = { 0, 200000 };

	    FD_ZERO(&r);
	    FD_SET(http.getfd(), &r);
	    if(select(http.getfd()+1, &r, 0, 0, &tv) > 0) http.process();
	}
	fonline = wason;

	closed = true;
	client = 0;
    }

    answers.clear();
    unanswered = 0;
    unconfirmed.clear();
}

void telegramhook::shutdown() {
    if(fonline) nethook::shutdown();

    if(receiver.joinable()) {
	stopping = true;

	/* any answer wakes the thread up */
	td_send(td_create_client_id(), "{\"@type\":\"getOption\",\"name\":\"version\"}");
	receiver.join();
    }
}

void telegramhook::exectimers() {
    nethook::exectimers();
    if(logged() && statechanged && timer_current-timer_save > PERIOD_SAVE) savestate();
}

// -- chats and people --------------------------------------------------------

string telegramhook::contactof(long long id) const {
    map<long long, chat>::const_iterator i = chats.find(id);
    bool person = i == chats.end() ? id > 0 : i->second.user;
    return (person ? "" : "#") + std::to_string(id);
}

long long telegramhook::chatof(const string &contact) const {
    string id = contact[0] == '#' ? contact.substr(1) : contact;
    if(id.empty() || id.find_first_not_of("0123456789", id[0] == '-' ? 1 : 0) != string::npos) return 0;
    return strtoll(id.c_str(), 0, 10);
}

/* put the chat on the contact list */
void telegramhook::list(long long id) {
    string cid = contactof(id);

    obtain(cid, chats[id].title);
    if(cid[0] == '#') setcontactstatus(cid, available); else
    if(statuses.count(id)) setcontactstatus(cid, statuses[id]);
}

void telegramhook::gotchat(const json &j) {
    long long id = jint(j, {"id"});
    chat &c = chats[id];

    c.type = jstr(j, {"type", "@type"});
    c.title = jstr(j, {"title"});
    c.user = c.type == "chatTypePrivate" ? jint(j, {"type", "user_id"}) : 0;
    c.group = max(jint(j, {"type", "supergroup_id"}), jint(j, {"type", "basic_group_id"}));
    c.channel = jbool(j, {"type", "is_channel"});
    c.unread = jint(j, {"unread_count"});
    c.last = max(c.last, jint(j, {"last_message", "id"}));

    rename(contactof(id), c.title);
    gotpositions(id, jget(j, {"positions"}));
}

/* only the chats in the main list are shown, not the archived ones */
void telegramhook::gotpositions(long long id, const json &positions) {
    if(!positions.is_array()) return;

    for(json::const_iterator i = positions.begin(); i != positions.end(); ++i)
	if(jstr(*i, {"list", "@type"}) == "chatListMain" && jint(*i, {"order"}) && !chats[id].listed) {
	    chats[id].listed = true;
	    if(logged()) list(id);
	}
}

void telegramhook::gotuser(const json &j) {
    long long id = jint(j, {"id"});
    string name = jstr(j, {"first_name"}), last = jstr(j, {"last_name"});

    if(!last.empty()) name += (name.empty() ? "" : " ") + last;
    users[id] = name;
    gotuserstatus(id, jget(j, {"status"}));
}

void telegramhook::gotuserstatus(long long id, const json &j) {
    string st = jstr(j, {"@type"});

    statuses[id] = st == "userStatusOnline" ? available :
	st == "userStatusRecently" ? away : offline;
    setcontactstatus(std::to_string(id), statuses[id]);
}

string telegramhook::sendername(const json &sender) const {
    if(jstr(sender, {"@type"}) == "messageSenderUser") {
	map<long long, string>::const_iterator i = users.find(jint(sender, {"user_id"}));
	return i == users.end() || i->second.empty() ? jstr(sender, {"user_id"}) : i->second;
    }

    map<long long, chat>::const_iterator c = chats.find(jint(sender, {"chat_id"}));
    return c == chats.end() ? jstr(sender, {"chat_id"}) : c->second.title;
}

// -- receiving ---------------------------------------------------------------

void telegramhook::gotmessage(const json &j, bool fromhistory) {
    long long cid = jint(j, {"chat_id"}), id = jint(j, {"id"});
    bool out = jbool(j, {"is_outgoing"}), service = false;
    string contact = contactof(cid), text;

    /* our own message on its way */
    if(jget(j, {"sending_state"}).is_object()) return;
    if(!id || shown.count(make_pair(cid, id)) || (shownupto.count(cid) && id <= shownupto[cid])) return;

    newest[cid] = max(newest[cid], id);
    statechanged = true;

    text = describe(jget(j, {"content"}), service);
    if(shown.size() >= MAX_SHOWN) shown.erase(shown.begin());
    shown[make_pair(cid, id)] = text;

    /* groups that we have only looked at, and the like */
    if(service || text.empty() || (!chats[cid].listed && !chats[cid].user)) return;

    if(jget(j, {"forward_info"}).is_object()) text = string("[") + _("forwarded") + "] " + text;

    /* what appears in a channel is said by the channel */
    if(contact[0] == '#' && !out && !(chats[cid].channel && jint(j, {"sender_id", "chat_id"}) == cid))
	text = sendername(jget(j, {"sender_id"})) + ": " + text;

    list(cid);
    received(contact, text, jint(j, {"date"}), out);
    if(!out) unseen[contact] = std::to_string(id);
}

void telegramhook::gotedited(const json &j) {
    long long cid = jint(j, {"chat_id"});
    bool service;
    string text;

    map<pair<long long, long long>, string>::iterator i = shown.find(make_pair(cid, jint(j, {"message_id"})));
    if(i == shown.end() || jstr(j, {"new_content", "@type"}) != "messageText") return;

    /* it also comes when a link preview is ready */
    text = describe(jget(j, {"new_content"}), service);
    if(text == i->second) return;

    i->second = text;
    received(contactof(cid), string(_("[edited] ")) + text);
}

string telegramhook::describe(const json &content, bool &service) const {
    string type = jstr(content, {"@type"}), what, details;
    service = false;

    if(type == "messageText") {
	string text = jstr(content, {"text", "text"});
	const json &e = jget(content, {"text", "entities"});

	/* links hidden behind words */
	if(e.is_array())
	for(json::const_iterator i = e.begin(); i != e.end(); ++i)
	    if(jstr(*i, {"type", "@type"}) == "textEntityTypeTextUrl")
		text += "\n<" + jstr(*i, {"type", "url"}) + ">";

	return text;
    }

    if(type == "messagePhoto") what = _("photo"); else
    if(type == "messageVideo") what = _("video"); else
    if(type == "messageAnimation") what = _("animation"); else
    if(type == "messageVoiceNote") what = _("voice message"); else
    if(type == "messageVideoNote") what = _("video message"); else
    if(type == "messageDocument") what = _("file"), details = jstr(content, {"document", "file_name"}); else
    if(type == "messageAudio") what = _("audio"), details = jstr(content, {"audio", "title"}); else
    if(type == "messageSticker") what = _("sticker"), details = jstr(content, {"sticker", "emoji"}); else
    if(type == "messageAnimatedEmoji") return jstr(content, {"emoji"}); else
    if(type == "messageDice") return jstr(content, {"emoji"}); else
    if(type == "messageCall") what = _("call"); else
    if(type == "messageLocation") {
	what = _("location");
	details = jget(content, {"location", "latitude"}).dump() + ", " + jget(content, {"location", "longitude"}).dump();
    } else if(type == "messageContact") {
	what = _("contact");
	details = jstr(content, {"contact", "first_name"}) + " " + jstr(content, {"contact", "last_name"}) + " " + jstr(content, {"contact", "phone_number"});
    } else if(type == "messagePoll") {
	const json &o = jget(content, {"poll", "options"});
	what = _("poll");
	details = jstr(content, {"poll", "question", "text"});
	if(o.is_array())
	for(json::const_iterator i = o.begin(); i != o.end(); ++i)
	    details += "\n( ) " + jstr(*i, {"text", "text"});
    } else {
	/* Members coming and going, new titles, pinned messages... Anything
	 * else that can't be shown should at least be announced. */
	static const char *kinds[] = { "messageChat", "messageBasicGroup", "messageSupergroup",
	    "messagePin", "messageForum", "messageVideoChat", "messageContactRegistered",
	    "messageScreenshotTaken", "messageInviteVideoChat", 0 };

	for(int i = 0; kinds[i]; i++)
	    if(!type.compare(0, strlen(kinds[i]), kinds[i])) service = true;

	what = type.compare(0, 7, "message") ? type : type.substr(7);
	if(what.empty()) return "";
    }

    string caption = jstr(content, {"caption", "text"});
    return "[" + what + "]" + (details.empty() ? "" : " " + details) + (caption.empty() ? "" : " " + caption);
}

void telegramhook::markread(const string &id, const string &mark) {
    request({ { "@type", "viewMessages" }, { "chat_id", chatof(id) },
	{ "message_ids", json::array({ strtoll(mark.c_str(), 0, 10) }) }, { "force_read", true } });
}

void telegramhook::sendstatus(imstatus st) {
    request({ { "@type", "setOption" }, { "name", "online" }, { "value", { { "@type", "optionValueBoolean" },
	{ "value", st == available || st == freeforchat } } } });
}

// -- sending -----------------------------------------------------------------

bool telegramhook::send(const imevent &ev) {
    string contact = nicktoid(ev.getcontact().nickname), text;
    long long id = chatof(contact);

    if(!logged() || !id || (ev.gettype() != imevent::message && ev.gettype() != imevent::url)) return false;

    text = toutf(ev.gettext());
    unanswered++;

    json j = { { "@type", "sendMessage" }, { "chat_id", id }, { "input_message_content",
	{ { "@type", "inputMessageText" }, { "text", { { "@type", "formattedText" }, { "text", text } } } } } };

    answer done = [this, id, contact, text](const json &r) {
	unanswered--;

	if(jstr(r, {"@type"}) == "error") {
	    notify(contact, string(_("The message was NOT delivered: ")) + jstr(r, {"message"}) + "\n\n" + text);
	} else {
	    unconfirmed.insert(make_pair(id, jint(r, {"id"})));
	}
    };

    if(id > 0 && !chats.count(id)) {
	/* there was no chat with this person yet */
	request({ { "@type", "createPrivateChat" }, { "user_id", id }, { "force", false } }, [this, j, done](const json &r) {
	    if(jstr(r, {"@type"}) == "error") done(r); else request(j, done);
	});
    } else {
	request(j, done);
    }

    return true;
}

// -- the contact list --------------------------------------------------------

void telegramhook::failedadd(const string &contact, const json &j) {
    logline(fromutf(contact) + ": " + jstr(j, {"message"}));
    setcontactstatus(contact, offline);
}

/* The contact was added by a name or a link, go on with the chat it leads to. */
void telegramhook::joined(const string &contact, const json &j) {
    long long id = jint(j, {"id"});
    string cid = contactof(id);

    if(!chats.count(id)) gotchat(j);
    cid = contactof(id);
    chats[id].listed = true;

    if(contact != cid) {
	internalchange guard(*this);
	icqcontact *c = find(contact);
	if(c) clist.remove(c->getdesc());
    }

    list(id);
    face.update();
}

void telegramhook::sendnewuser(const imcontact &ic) {
    string contact = nicktoid(ic.nickname), name = contact;

    if(internal || !logged()) return;

    if(contact[0] != '#') {
	if(chatof(contact) > 0 && contact[0] != '+') {
	    requestinfo(ic);

	} else if(contact[0] == '+') {
	    request({ { "@type", "searchUserByPhoneNumber" }, { "phone_number", contact }, { "only_local", false } },
		[this, contact](const json &r) {
		    if(jstr(r, {"@type"}) == "error") {
			failedadd(contact, r);
		    } else {
			request({ { "@type", "createPrivateChat" }, { "user_id", jint(r, {"id"}) }, { "force", false } },
			    [this, contact](const json &r) {
				if(jstr(r, {"@type"}) == "error") failedadd(contact, r); else joined(contact, r);
			    });
		    }
		});

	} else {
	    if(name[0] == '@') name.erase(0, 1);
	    request({ { "@type", "searchPublicChat" }, { "username", name } }, [this, contact](const json &r) {
		if(jstr(r, {"@type"}) == "error") failedadd(contact, r); else joined(contact, r);
	    });
	}
	return;
    }

    name.erase(0, 1);

    answer entered = [this, contact](const json &r) {
	if(jstr(r, {"@type"}) == "error") failedadd(contact, r); else joined(contact, r);
    };

    if(name.find("t.me/+") != string::npos || name.find("t.me/joinchat/") != string::npos) {
	request({ { "@type", "joinChatByInviteLink" }, { "invite_link", name } }, entered);

    } else if(long long id = chatof(contact)) {
	request({ { "@type", "joinChat" }, { "chat_id", id } }, [this, contact](const json &r) {
	    if(jstr(r, {"@type"}) == "error") failedadd(contact, r);
	});

    } else {
	string::size_type pos = name.rfind('/');
	if(pos != string::npos) name.erase(0, pos+1);
	if(name[0] == '@') name.erase(0, 1);

	request({ { "@type", "searchPublicChat" }, { "username", name } }, [this, contact, entered](const json &r) {
	    if(jstr(r, {"@type"}) == "error") {
		failedadd(contact, r);
	    } else {
		json found = r;
		request({ { "@type", "joinChat" }, { "chat_id", jint(r, {"id"}) } }, [entered, found](const json &a) {
		    entered(jstr(a, {"@type"}) == "error" ? a : found);
		});
	    }
	});
    }
}

void telegramhook::removeuser(const imcontact &ic) {
    string contact = nicktoid(ic.nickname);
    long long id = chatof(contact);

    /* chats with people are only taken off the list */
    if(internal || !logged() || contact[0] != '#' || !id) return;

    chats[id].listed = false;
    request({ { "@type", "leaveChat" }, { "chat_id", id } }, [this](const json &r) {
	if(jstr(r, {"@type"}) == "error") logline(jstr(r, {"message"}));
    });
}

void telegramhook::requestinfo(const imcontact &ic) {
    string contact = nicktoid(ic.nickname);
    long long id = chatof(contact);

    if(!logged() || id <= 0 || contact[0] == '#') return;

    request({ { "@type", "getUser" }, { "user_id", id } }, [this, id, contact](const json &r) {
	if(jstr(r, {"@type"}) == "error") {
	    logline(jstr(r, {"message"}));
	    return;
	}

	gotuser(r);
	rename(contact, users[id]);

	icqcontact *c = find(contact);
	if(!c) (c = clist.get(contactroot))->setnick(fromutf(users[id]));

	icqcontact::basicinfo bi = c->getbasicinfo();
	icqcontact::moreinfo mi = c->getmoreinfo();
	const json &names = jget(r, {"usernames", "active_usernames"});

	bi.fname = fromutf(jstr(r, {"first_name"}));
	bi.lname = fromutf(jstr(r, {"last_name"}));
	if(!jstr(r, {"phone_number"}).empty()) bi.cellular = "+" + fromutf(jstr(r, {"phone_number"}));
	if(names.is_array() && !names.empty() && names[0].is_string())
	    mi.homepage = "https://t.me/" + fromutf(names[0].get<string>());

	c->setbasicinfo(bi);
	c->setmoreinfo(mi);

	request({ { "@type", "getUserFullInfo" }, { "user_id", id } }, [this, contact](const json &r) {
	    icqcontact *c = find(contact);
	    if(!c) c = clist.get(contactroot);
	    c->setabout(fromutf(jstr(r, {"bio", "text"})));
	});
    });
}

void telegramhook::lookup(const imsearchparams &params, verticalmenu &dest) {
    searchdest = &dest;
    clearfound();

    if(!params.room.empty()) {
	request({ { "@type", "searchChatMembers" }, { "chat_id", chatof(nicktoid(params.room)) },
	    { "query", "" }, { "limit", 200 } }, [this](const json &r) {
		vector<pair<string, string> > lst;
		const json &m = jget(r, {"members"});

		if(jstr(r, {"@type"}) == "error") logline(jstr(r, {"message"}));

		if(m.is_array())
		for(json::const_iterator i = m.begin(); i != m.end(); ++i)
		    if(jstr(*i, {"member_id", "@type"}) == "messageSenderUser")
			lst.push_back(make_pair(jstr(*i, {"member_id", "user_id"}), sendername(jget(*i, {"member_id"}))));

		showfound(lst, true);
	    });

    } else {
	string what = toutf(params.nick);

	request({ { "@type", "searchContacts" }, { "query", what }, { "limit", 50 } }, [this, what](const json &own) {
	    json u = jget(own, {"user_ids"});

	    request({ { "@type", "searchPublicChats" }, { "query", what } }, [this, u](const json &r) {
		vector<pair<string, string> > lst;
		const json &c = jget(r, {"chat_ids"});

		if(u.is_array())
		for(json::const_iterator i = u.begin(); i != u.end(); ++i)
		    if(i->is_number_integer()) {
			long long id = i->get<long long>();
			lst.push_back(make_pair(std::to_string(id), users[id].empty() ? std::to_string(id) : users[id]));
		    }

		if(c.is_array())
		for(json::const_iterator i = c.begin(); i != c.end(); ++i)
		    if(i->is_number_integer()) {
			long long id = i->get<long long>();
			lst.push_back(make_pair(contactof(id), chats[id].title.empty() ? contactof(id) : chats[id].title));
		    }

		showfound(lst);
	    });
	});
    }
}

static int removeentry(const char *path, const struct stat *, int, struct FTW *) {
    return remove(path);
}

void telegramhook::ouridchanged(const icqconf::imaccount &ia) {
    icqconf::imaccount acc = ia;

    if(ia.empty()) {
	if(!fonline && !access(datadir().c_str(), F_OK)) {
	    nftw(datadir().c_str(), &removeentry, 16, FTW_DEPTH | FTW_PHYS);
	    unlink(statefile().c_str());
	    logline(_("local data deleted. end the session in the official application"));
	}

    } else if(waitinguser()) {
	if(authstate == "authorizationStateWaitCode" ? !acc.additional["code"].empty() : !acc.password.empty())
	    authorize();

    } else if(!fonline && manualstatus == offline && conf->getstatus(proto) != offline
    && !acc.additional["apiid"].empty() && !acc.additional["apihash"].empty()) {
	/* what was missing may be there now */
	setstatus(conf->getstatus(proto));
    }
}

#endif
