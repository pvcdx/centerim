#ifndef __XMPPTLS_H__
#define __XMPPTLS_H__

#include <config.h>

#ifdef BUILD_JABBER

#include <string>
#include <vector>

#include <stddef.h>

/*
*
* The little of TLS and cryptography that XMPP needs, on top of either
* OpenSSL or GnuTLS. Works with nonblocking sockets.
*
*/

class tlsconn {
    public:
	enum result {
	    tlsOk = 0,
	    tlsError = -1,
	    tlsWantRead = -2,
	    tlsWantWrite = -3
	};

    private:
	struct impl;
	impl *p;

	tlsconn(const tlsconn &);
	tlsconn &operator=(const tlsconn &);

    public:
	tlsconn();
	~tlsconn();

	/* servername is announced to the server. directtls: no STARTTLS came
	 * before, so the server is told which protocol is wanted */
	bool start(int fd, const std::string &servername, bool directtls);
	int handshake();

	/* the certificate has to be issued by a trusted authority for at
	 * least one of the names. must be asked for after the handshake,
	 * which itself doesn't refuse any certificate */
	bool verify(const std::vector<std::string> &names, std::string &reason);
	std::string fingerprint() const;        /* SHA-256 in hex */

	/* a number of bytes, 0 at the end of the connection, or a result */
	int read(char *buf, int len);
	int write(const char *buf, int len);

	/* say goodbye politely, doesn't wait for the answer */
	void bye();

	std::string error() const;
};

enum hashtype { hashSHA1, hashSHA256, hashSHA512 };

std::string hashdata(hashtype t, const std::string &data);
std::string hashhmac(hashtype t, const std::string &key, const std::string &data);
std::string hashpbkdf2(hashtype t, const std::string &password, const std::string &salt, int iterations);
std::string randombytes(size_t len);

std::string tohex(const std::string &data);
std::string base64encode(const std::string &data);
bool base64decode(const std::string &text, std::string &data);

#endif

#endif
