#ifndef __MASTODONHOOK_H__
#define __MASTODONHOOK_H__

#include "nethook.h"

#ifdef BUILD_MASTODON

/*
* The home timeline is the channel "#home", what is written there gets posted.
* People are contacts named "user@server", and what is written to them goes
* out as a direct message. Posts are numbered, so that commands can refer to
* them: "/reply 12 some text", "/boost 12", "/fav 12".
*/

class mastodonhook: public nethook {
    protected:
	struct outgoing {
	    string contact, path, text, key;
	    string parent;              /* to be looked at before replying */
	    httpparams params;
	    imevent *ev;
	    int tries;
	    bool direct;
	};

	string baseurl, token, userid, acct, clientid, clientsecret;
	string lasthome, lastnotification;
	time_t timer_home, timer_notifications, timer_send;
	bool sending, askinghome, askingnotifications;
	int errors;

	deque<outgoing> outbox;
	set<string> sentids;            /* what was posted from here */

	int firstpost;                  /* number of posts[0] */
	deque<string> posts;            /* the ids of the numbered posts */
	map<string, string> threads;    /* contact -> last direct message */

	typedef std::function<void(const httpresponse &, const json &)> answer;

	void call(const string &method, const string &path, const httpparams &params, answer done,
	    const string &idempotency = "");
	static string failure(const httpresponse &r, const json &j);
	void setbase();

	string statefile() const;
	void loadstate();
	void savestate();

	void registerapp();
	void gettoken(const string &code);
	void verify();
	void failed(const httpresponse &r, const json &j);

	void gethome();
	void getnotifications();
	void gotnotification(const json &j);

	int number(const string &id);
	string postid(int number) const;
	string authorof(const json &account) const;
	string fullacct(const string &acct) const;
	string describe(const json &status) const;
	static string plaintext(const string &html);

	bool homewanted() const;
	bool command(const string &contact, const string &text, outgoing &o);
	void deliver();
	void prepare();
	void finished(const httpresponse &r, const json &j);

	void cutoff();
	bool pending() const { return !outbox.empty(); }
	void postponeall();

    public:
	mastodonhook();
	~mastodonhook();

	void connect();
	void exectimers();

	bool send(const imevent &ev);

	void sendnewuser(const imcontact &c);
	void removeuser(const imcontact &c);

	void requestinfo(const imcontact &c);
	void lookup(const imsearchparams &params, verticalmenu &dest);

	vector<accountparam> getaccountparams() const;
	void ouridchanged(const icqconf::imaccount &ia);
};

extern mastodonhook mdhook;

#endif

#endif
