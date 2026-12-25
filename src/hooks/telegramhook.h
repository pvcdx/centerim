#ifndef __TELEGRAMHOOK_H__
#define __TELEGRAMHOOK_H__

#include "nethook.h"

#ifdef BUILD_TELEGRAM

#include <atomic>
#include <thread>

/*
* Telegram through the JSON interface of TDLib, https://core.telegram.org/tdlib
* The library is loaded when it is needed first, so that it isn't required to
* build or run the program.
*
* People are contacts named by the numeric id, groups are channels: "#-100123".
*/

class telegramhook: public nethook {
    protected:
	struct chat {
	    string title, type;
	    long long user, group;      /* user or (super)group id */
	    long long last, unread;     /* newest message, how many are unread */
	    bool listed, channel;

	    chat(): user(0), group(0), last(0), unread(0), listed(false), channel(false) {}
	};

	typedef std::function<void(const json &)> answer;

	/* the library */
	void *library;
	int (*td_create_client_id)();
	void (*td_send)(int client, const char *request);
	const char *(*td_receive)(double timeout);
	const char *(*td_execute)(const char *request);

	std::thread receiver;
	std::atomic<bool> stopping;

	int client;
	bool closed, waiting;
	string authstate;
	unsigned long counter;
	map<string, answer> answers;

	map<long long, chat> chats;
	map<long long, string> users;
	map<long long, imstatus> statuses;
	long long myid;

	/* what was shown: up to a message in the earlier sessions, and one by
	 * one in this one, along with the text to recognize the changes */
	map<long long, long long> shownupto, newest;
	map<pair<long long, long long>, string> shown;
	bool firstlogin, statechanged;
	time_t timer_save;

	set<pair<long long, long long> > unconfirmed;
	int unanswered;

	bool loadlibrary();
	void receive();
	void request(json j, answer done = answer());
	void got(const json &j);

	string statefile() const;
	string datadir() const;
	void loadstate();
	void savestate();

	void gotauthorization(const json &state);
	void authorize();
	void ready();
	void catchup(long long id);

	void gotchat(const json &j);
	void gotpositions(long long id, const json &positions);
	void gotuser(const json &j);
	void gotuserstatus(long long id, const json &j);
	void gotmessage(const json &j, bool fromhistory = false);
	void gotedited(const json &j);

	string contactof(long long chat) const;
	long long chatof(const string &contact) const;
	void list(long long id);
	string sendername(const json &sender) const;
	string describe(const json &content, bool &service) const;
	void joined(const string &contact, const json &j);
	void failedadd(const string &contact, const json &j);

	void cutoff();
	void sendstatus(imstatus st);
	void markread(const string &id, const string &mark);
	bool pending() const { return unanswered || !unconfirmed.empty(); }

    public:
	telegramhook();
	~telegramhook();

	void connect();
	void exectimers();
	void shutdown();
	bool waitinguser() const { return fonline && waiting; }

	bool send(const imevent &ev);

	void sendnewuser(const imcontact &c);
	void removeuser(const imcontact &c);

	void requestinfo(const imcontact &c);
	void lookup(const imsearchparams &params, verticalmenu &dest);

	vector<accountparam> getaccountparams() const;
	void ouridchanged(const icqconf::imaccount &ia);
};

extern telegramhook tghook;

#endif

#endif
