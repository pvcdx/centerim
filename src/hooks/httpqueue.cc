/*
*
* HTTP(S) requests for the protocol hooks, built on libcurl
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

#include "httpqueue.h"

#include "icqconf.h"

#include <curl/curl.h>

#include <deque>
#include <mutex>
#include <thread>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

/* larger answers are given up on, so that no server can exhaust the memory */
#define MAX_RESPONSE    (64*1024*1024)

struct transfer {
    httprequest req;
    httpresponse resp;
    std::function<void()> task;     /* used instead of a request by post() */
    unsigned long generation;
    CURL *easy;
    struct curl_slist *headers;
    char errbuf[CURL_ERROR_SIZE];

    /* the settings are read on the main thread when the request is made */
    std::string proxy, proxyauth, bindhost;

    transfer(): generation(0), easy(0), headers(0) { errbuf[0] = 0; }

    ~transfer() {
	if(easy) curl_easy_cleanup(easy);
	if(headers) curl_slist_free_all(headers);
    }
};

typedef std::shared_ptr<transfer> transferptr;

struct httpqueue::worker {
    std::mutex lock;
    std::thread thread;
    std::deque<transferptr> incoming, finished;
    unsigned long generation;
    bool stopping;
    int notify[2];
    CURLM *multi;

    worker();
    ~worker();

    void run();
    void prepare(transfer &t);
    void finish(const transferptr &t);
    void wakeup() { curl_multi_wakeup(multi); }
};

// ----------------------------------------------------------------------------

static size_t writecb(char *data, size_t size, size_t count, void *arg) {
    transfer *t = static_cast<transfer *>(arg);
    if(t->resp.body.size() + size*count > MAX_RESPONSE) return 0;
    t->resp.body.append(data, size*count);
    return size*count;
}

static size_t headercb(char *data, size_t size, size_t count, void *arg) {
    transfer *t = static_cast<transfer *>(arg);
    static const char name[] = "retry-after:";
    std::string h(data, size*count);

    if(!strncasecmp(h.c_str(), name, sizeof(name)-1))
	t->resp.retryafter = atol(h.c_str()+sizeof(name)-1);

    return size*count;
}

httpqueue::worker::worker(): generation(0), stopping(false) {
    static bool initialized = false;

    if(!initialized) {
	curl_global_init(CURL_GLOBAL_DEFAULT);
	initialized = true;
    }

    notify[0] = notify[1] = -1;

    if(!pipe(notify)) {
	for(int i = 0; i < 2; i++) {
	    fcntl(notify[i], F_SETFL, fcntl(notify[i], F_GETFL) | O_NONBLOCK);
	    fcntl(notify[i], F_SETFD, FD_CLOEXEC);
	}
    }

    multi = curl_multi_init();

    /* signals are for the main thread, the handlers there are not reentrant */
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);
    thread = std::thread([this]() { run(); });
    pthread_sigmask(SIG_SETMASK, &old, 0);
}

httpqueue::worker::~worker() {
    {
	std::lock_guard<std::mutex> guard(lock);
	stopping = true;
    }

    wakeup();
    thread.join();
    curl_multi_cleanup(multi);

    if(notify[0] != -1) close(notify[0]);
    if(notify[1] != -1) close(notify[1]);
}

void httpqueue::worker::prepare(transfer &t) {
    CURL *e = t.easy = curl_easy_init();

    curl_easy_setopt(e, CURLOPT_PRIVATE, &t);
    curl_easy_setopt(e, CURLOPT_URL, t.req.url.c_str());
    curl_easy_setopt(e, CURLOPT_ERRORBUFFER, t.errbuf);
    curl_easy_setopt(e, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(e, CURLOPT_USERAGENT, PACKAGE "/" VERSION);
    curl_easy_setopt(e, CURLOPT_ACCEPT_ENCODING, "");
    curl_easy_setopt(e, CURLOPT_CONNECTTIMEOUT, 30L);
    curl_easy_setopt(e, CURLOPT_TIMEOUT, t.req.maxtime);
    curl_easy_setopt(e, CURLOPT_WRITEFUNCTION, &writecb);
    curl_easy_setopt(e, CURLOPT_WRITEDATA, &t);
    curl_easy_setopt(e, CURLOPT_HEADERFUNCTION, &headercb);
    curl_easy_setopt(e, CURLOPT_HEADERDATA, &t);

#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(e, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(e, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(e, CURLOPT_PROTOCOLS, (long) (CURLPROTO_HTTP | CURLPROTO_HTTPS));
    curl_easy_setopt(e, CURLOPT_REDIR_PROTOCOLS, (long) (CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif

#if LIBCURL_VERSION_NUM >= 0x075700
    /* don't wait for a stuck name lookup when the program is closed */
    curl_easy_setopt(e, CURLOPT_QUICK_EXIT, 1L);
#endif

    if(t.req.method == "GET") {
	curl_easy_setopt(e, CURLOPT_FOLLOWLOCATION, 1L);
	curl_easy_setopt(e, CURLOPT_MAXREDIRS, 5L);
    } else {
	curl_easy_setopt(e, CURLOPT_POST, 1L);
	curl_easy_setopt(e, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) t.req.body.size());
	curl_easy_setopt(e, CURLOPT_POSTFIELDS, t.req.body.c_str());
	curl_easy_setopt(e, CURLOPT_CUSTOMREQUEST, t.req.method.c_str());
    }

    for(std::vector<std::string>::const_iterator ih = t.req.headers.begin(); ih != t.req.headers.end(); ++ih)
	t.headers = curl_slist_append(t.headers, ih->c_str());
    if(t.headers)
	curl_easy_setopt(e, CURLOPT_HTTPHEADER, t.headers);

    if(!t.req.user.empty()) {
	curl_easy_setopt(e, CURLOPT_HTTPAUTH, (long) CURLAUTH_DIGEST);
	curl_easy_setopt(e, CURLOPT_USERNAME, t.req.user.c_str());
	curl_easy_setopt(e, CURLOPT_PASSWORD, t.req.password.c_str());
    }

    if(!t.proxy.empty()) {
	curl_easy_setopt(e, CURLOPT_PROXY, t.proxy.c_str());
	if(!t.proxyauth.empty())
	    curl_easy_setopt(e, CURLOPT_PROXYUSERPWD, t.proxyauth.c_str());
    }

    if(!t.bindhost.empty())
	curl_easy_setopt(e, CURLOPT_INTERFACE, t.bindhost.c_str());
}

void httpqueue::worker::finish(const transferptr &t) {
    if(t->easy) curl_easy_cleanup(t->easy);
    t->easy = 0;

    std::lock_guard<std::mutex> guard(lock);
    if(t->task) t->generation = generation; else
    if(t->generation != generation) return;

    finished.push_back(t);

    /* if the pipe is full, the main thread has enough to wake up for */
    char c = 0;
    if(write(notify[1], &c, 1) < 0) { }
}

void httpqueue::worker::run() {
    std::map<CURL *, transferptr> active;
    std::map<CURL *, transferptr>::iterator ia;

    for(;;) {
	std::deque<transferptr> fresh;
	unsigned long current;

	{
	    std::lock_guard<std::mutex> guard(lock);
	    if(stopping) break;
	    fresh.swap(incoming);
	    current = generation;
	}

	for(ia = active.begin(); ia != active.end(); ) {
	    if(ia->second->generation != current) {
		curl_multi_remove_handle(multi, ia->first);
		active.erase(ia++);
	    } else {
		++ia;
	    }
	}

	for(std::deque<transferptr>::iterator i = fresh.begin(); i != fresh.end(); ++i) {
	    prepare(**i);
	    active[(*i)->easy] = *i;
	    curl_multi_add_handle(multi, (*i)->easy);
	}

	int running, left;
	curl_multi_perform(multi, &running);

	while(CURLMsg *msg = curl_multi_info_read(multi, &left)) {
	    if(msg->msg != CURLMSG_DONE) continue;

	    CURL *e = msg->easy_handle;
	    CURLcode result = msg->data.result;
	    transferptr t = active[e];

	    curl_easy_getinfo(e, CURLINFO_RESPONSE_CODE, &t->resp.code);

	    if(result != CURLE_OK) {
		t->resp.error = t->errbuf[0] ? t->errbuf : curl_easy_strerror(result);
		t->resp.code = 0;
	    }

	    curl_multi_remove_handle(multi, e);
	    active.erase(e);
	    finish(t);
	}

	curl_multi_poll(multi, 0, 0, 60000, 0);
    }

    for(ia = active.begin(); ia != active.end(); ++ia)
	curl_multi_remove_handle(multi, ia->first);
}

// ----------------------------------------------------------------------------

httpqueue::httpqueue() {
}

httpqueue::~httpqueue() {
}

void httpqueue::submit(const httprequest &r) {
    transferptr t(new transfer);

    t->req = r;
    t->resp.url = r.url;

    if(!conf->gethttpproxyhost().empty()) {
	t->proxy = "http://" + conf->gethttpproxyhost() + ":" + std::to_string(conf->gethttpproxyport());
	if(!conf->gethttpproxyuser().empty())
	    t->proxyauth = conf->gethttpproxyuser() + ":" + conf->gethttpproxypasswd();
    }

    if(!conf->getbindhost().empty())
	t->bindhost = "host!" + conf->getbindhost();

    start();

    {
	std::lock_guard<std::mutex> guard(w->lock);
	t->generation = w->generation;
	w->incoming.push_back(t);
    }

    w->wakeup();
}

void httpqueue::start() {
    if(!w) w.reset(new worker);
}

void httpqueue::post(const std::function<void()> &task) {
    transferptr t(new transfer);
    t->task = task;
    w->finish(t);
}

void httpqueue::cancelall() {
    if(!w) return;

    {
	std::lock_guard<std::mutex> guard(w->lock);
	w->generation++;
	w->incoming.clear();
	w->finished.clear();
    }

    w->wakeup();
}

int httpqueue::getfd() const {
    return w ? w->notify[0] : -1;
}

void httpqueue::process() {
    /* the callbacks may well make new requests or cancel the old ones */
    std::shared_ptr<worker> self = w;
    if(!self) return;

    char buf[64];
    while(read(self->notify[0], buf, sizeof(buf)) > 0);

    for(;;) {
	transferptr t;

	{
	    std::lock_guard<std::mutex> guard(self->lock);
	    if(self->finished.empty()) break;
	    t = self->finished.front();
	    self->finished.pop_front();
	}

	if(t->task) t->task(); else
	if(t->req.done) t->req.done(t->resp);
    }
}

std::string httpqueue::escape(const std::string &text) {
    static const char hex[] = "0123456789ABCDEF";
    std::string r;

    for(std::string::const_iterator i = text.begin(); i != text.end(); ++i) {
	unsigned char c = *i;

	if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	|| c == '-' || c == '_' || c == '.' || c == '~') {
	    r += c;
	} else {
	    r += '%';
	    r += hex[c >> 4];
	    r += hex[c & 15];
	}
    }

    return r;
}

void httprequest::setform(const httpparams &params) {
    body = "";

    for(httpparams::const_iterator i = params.begin(); i != params.end(); ++i) {
	if(!body.empty()) body += "&";
	body += httpqueue::escape(i->first) + "=" + httpqueue::escape(i->second);
    }

    headers.push_back("Content-Type: application/x-www-form-urlencoded");
}

std::string httpresponse::describe() const {
    if(!error.empty()) return error;
    return "HTTP " + std::to_string(code);
}
