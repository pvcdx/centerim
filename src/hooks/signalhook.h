#ifndef __SIGNALHOOK_H__
#define __SIGNALHOOK_H__

#include "nethook.h"

#ifdef BUILD_SIGNAL

/*
* Signal through signal-cli, https://github.com/AsamK/signal-cli
* The program is started in its JSON-RPC mode and talks over pipes, one JSON
* object per line. CenterIM has to be linked to a phone with "signal-cli link"
* beforehand.
*
* People are contacts named by the phone number, or by the account's UUID when
* the number is hidden. Groups are channels: "#" and the group id.
*/

class signalhook: public nethook {
    protected:
	struct group {
	    string name;
	    vector<string> members;
	    bool member;
	    group(): member(true) {}
	};

	struct outgoing {
	    string contact, text;
	    json params;
	    imevent *ev;
	};

	typedef std::function<void(const json &)> answer;

	pid_t pid;
	int infd, outfd, errfd;         /* the program's input, output and error output */
	vector<pid_t> ending;           /* told to end, but not collected yet */
	string inbuf, outbuf, errbuf;
	string lasterror;
	unsigned long counter;
	map<string, answer> answers;

	map<string, string> names;      /* contact id -> name */
	map<string, string> numbers;    /* uuid -> contact id */
	map<string, group> groups;

	deque<outgoing> outbox;
	bool sending;

	bool start();
	void stop();
	void collect();
	void readoutput();
	void readerrors();
	void writeinput();
	void exited();

	void request(const string &method, const json &params, answer done = answer());
	void got(const json &j);
	void gotenvelope(const json &e);
	void gotdata(const string &sender, const json &d, const json &envelope, bool edited);

	void getcontacts();
	void getgroups();
	void gotgroups(const json &lst);

	string person(const string &number, const string &uuid);
	string personname(const string &id) const;
	string describe(const json &d) const;
	json target(const string &contact) const;
	void deliver();

	void cutoff();
	void markread(const string &id, const string &mark);
	bool pending() const { return !outbox.empty(); }
	void postponeall();

    public:
	signalhook();
	~signalhook();

	void connect();
	void main();

	void getsockets(fd_set &rfds, fd_set &wfds, fd_set &efds, int &hsocket) const;
	bool isoursocket(fd_set &rfds, fd_set &wfds, fd_set &efds) const;

	bool send(const imevent &ev);

	void sendnewuser(const imcontact &c);
	void removeuser(const imcontact &c);

	void requestinfo(const imcontact &c);
	void lookup(const imsearchparams &params, verticalmenu &dest);

	vector<accountparam> getaccountparams() const;
	void ouridchanged(const icqconf::imaccount &ia);
};

extern signalhook sghook;

#endif

#endif
