#ifndef __HTTPQUEUE_H__
#define __HTTPQUEUE_H__

/*
*
* HTTP(S) requests for the protocol hooks, built on libcurl.
*
* All network work, name lookups included, happens on a worker thread, so a
* slow server never freezes the interface. Finished requests are handed back
* through a pipe that the main loop selects on: the callbacks always run on
* the main thread, from within process().
*
*/

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

struct httpresponse {
    long code;                  /* HTTP status, 0 if there was no answer */
    std::string error;          /* what went wrong on the network, if anything */
    std::string body;
    std::string url;            /* the URL that was asked for */
    long retryafter;            /* seconds, from the Retry-After header */

    httpresponse(): code(0), retryafter(0) {}

    bool ok() const { return error.empty() && code >= 200 && code < 300; }

    /* a short description for the log window */
    std::string describe() const;
};

typedef std::vector<std::pair<std::string, std::string> > httpparams;

struct httprequest {
    std::string method, url, body;
    std::vector<std::string> headers;
    std::string user, password; /* used for digest authentication */
    long maxtime;               /* seconds for the whole exchange */
    std::function<void(const httpresponse &)> done;

    httprequest(const std::string &amethod = "GET", const std::string &aurl = "")
	: method(amethod), url(aurl), maxtime(60) {}

    /* sends the parameters as an HTML form */
    void setform(const httpparams &params);
};

class httpqueue {
    private:
	struct worker;
	std::shared_ptr<worker> w;

	httpqueue(const httpqueue &);
	httpqueue &operator=(const httpqueue &);

    public:
	httpqueue();
	~httpqueue();

	void submit(const httprequest &r);

	/* have a function called on the main thread as soon as it is idle.
	 * may be used from any thread, but only after start() */
	void post(const std::function<void()> &task);
	void start();

	/* drops every request. their callbacks will not be called */
	void cancelall();

	/* the descriptor to select for reading, -1 until the first request */
	int getfd() const;

	/* call the callbacks of the finished requests */
	void process();

	static std::string escape(const std::string &text);
};

#endif
