#ifndef __MATRIXHOOK_H__
#define __MATRIXHOOK_H__

#include "nethook.h"

#ifdef BUILD_MATRIX

/*
* Rooms are channels named "#" and the room id. Rooms marked as direct chats
* are shown as the user on the other side, "@name:server".
*/

class matrixhook: public nethook {
    protected:
	struct room {
	    string name, alias;
	    string direct;              /* the other user, if a direct chat */
	    bool joined, encrypted, warned;
	    bool fresh;                 /* nothing was received from it so far */
	    long long joinedts;         /* when we joined, if known */
	    vector<string> heroes;

	    room(): joined(false), encrypted(false), warned(false), fresh(true), joinedts(0) {}
	};

	struct outgoing {
	    string txnid;
	    json content;
	    imevent *ev;
	    int tries;
	};

	string baseurl, token, userid, since, account;
	long long lastts;               /* server time in ms of the newest event shown */
	int syncerrors;

	map<string, room> rooms;
	map<string, string> names;      /* user id -> display name */
	map<string, string> directs;    /* user id -> room id */
	set<string> creating;           /* users a room is being made for */

	/* messages go out one by one in every chat to keep the order.
	 * the key is a contact id */
	map<string, deque<outgoing> > outbox;
	set<string> sending;
	map<string, time_t> retryat;

	typedef std::function<void(const httpresponse &, const json &)> answer;

	httprequest request(const string &method, const string &path) const;
	void call(const string &method, const string &path, const json &body, answer done, long maxtime = 60);
	static string failure(const httpresponse &r, const json &j);

	string statefile() const;
	void loadstate();
	void savestate();
	void forget();

	void discover();
	void login();
	void checktoken();
	void begin();
	void sync();

	void gotsync(const json &j);
	void gotroom(const string &id, const json &j, bool initial);
	void gotstate(const string &id, const json &ev);
	void gotevent(const string &id, const json &ev, bool history);
	void gotinvite(const string &id, const json &j);
	void setdirect(const string &user, const string &id);

	string contactof(const string &roomid) const;
	string roomof(const string &contactid) const;
	string roomname(const string &roomid) const;
	string username(const string &user) const;
	string describe(const json &content, const string &sender, bool &emote) const;

	void join(const string &idoralias, const string &contactid);
	void createdirect(const string &user);
	void deliver(const string &contactid);
	void delivered(const string &contactid, const httpresponse &r, const json &j);
	void undeliverable(const string &contactid, const string &reason);

	void cutoff();
	void sendstatus(imstatus st);
	void markread(const string &id, const string &mark);
	bool pending() const;
	void postponeall();

    public:
	matrixhook();
	~matrixhook();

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

extern matrixhook mxhook;

#endif

#endif
