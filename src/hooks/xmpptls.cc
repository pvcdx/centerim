/*
*
* TLS and cryptography for the Jabber protocol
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

#include "xmpptls.h"

#ifdef BUILD_JABBER

#include <mutex>

#include <errno.h>
#include <string.h>

using std::string;
using std::vector;

#ifdef HAVE_OPENSSL

// -- OpenSSL -----------------------------------------------------------------

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

struct tlsconn::impl {
    SSL *ssl;
    string error;

    impl(): ssl(0) {}
    ~impl() { if(ssl) SSL_free(ssl); }

    int failure(int r, const char *what);
};

static SSL_CTX *getcontext() {
    static std::once_flag once;
    static SSL_CTX *ctx = 0;

    std::call_once(once, []() {
	if((ctx = SSL_CTX_new(TLS_client_method()))) {
	    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	    SSL_CTX_set_default_verify_paths(ctx);
	    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

	    /* verify() looks at the result, so that it can tell what is wrong */
	    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);
	}
    });

    return ctx;
}

int tlsconn::impl::failure(int r, const char *what) {
    int e = errno;

    switch(SSL_get_error(ssl, r)) {
	case SSL_ERROR_WANT_READ: return tlsWantRead;
	case SSL_ERROR_WANT_WRITE: return tlsWantWrite;
	case SSL_ERROR_ZERO_RETURN: return 0;
    }

    unsigned long code = ERR_peek_last_error();
    const char *reason = code ? ERR_reason_error_string(code) : 0;

    error = string(what) + ": " + (reason ? reason : e ? strerror(e) : "connection closed");
    ERR_clear_error();
    return tlsError;
}

tlsconn::tlsconn(): p(new impl) {
}

tlsconn::~tlsconn() {
    delete p;
}

static bool isaddress(const string &name) {
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(name.c_str());
    if(ip) ASN1_OCTET_STRING_free(ip); else ERR_clear_error();
    return ip;
}

bool tlsconn::start(int fd, const string &servername, bool directtls) {
    static const unsigned char alpn[] = "\x0bxmpp-client";
    SSL_CTX *ctx = getcontext();

    if(!ctx || !(p->ssl = SSL_new(ctx)) || !SSL_set_fd(p->ssl, fd)) {
	p->error = "cannot initialize TLS";
	return false;
    }

    if(!isaddress(servername)) SSL_set_tlsext_host_name(p->ssl, servername.c_str());
    if(directtls) SSL_set_alpn_protos(p->ssl, alpn, sizeof(alpn)-1);
    return true;
}

int tlsconn::handshake() {
    ERR_clear_error();
    int r = SSL_connect(p->ssl);
    if(r == 1) return tlsOk;

    r = p->failure(r, "TLS handshake");
    return r ? r : tlsError;
}

bool tlsconn::verify(const vector<string> &names, string &reason) {
    X509 *cert = SSL_get_peer_certificate(p->ssl);
    bool ok = false;

    if(!cert) {
	reason = "no certificate";
	return false;
    }

    long r = SSL_get_verify_result(p->ssl);

    if(r != X509_V_OK) {
	reason = X509_verify_cert_error_string(r);
    } else {
	for(vector<string>::const_iterator i = names.begin(); i != names.end() && !ok; ++i)
	    ok = (isaddress(*i) ? X509_check_ip_asc(cert, i->c_str(), 0) :
		X509_check_host(cert, i->c_str(), i->size(), 0, 0)) == 1;

	if(!ok) reason = "issued for another name";
    }

    X509_free(cert);
    return ok;
}

string tlsconn::fingerprint() const {
    unsigned char buf[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    X509 *cert = SSL_get_peer_certificate(p->ssl);

    if(!cert) return "";
    X509_digest(cert, EVP_sha256(), buf, &len);
    X509_free(cert);
    return tohex(string((char *) buf, len));
}

int tlsconn::read(char *buf, int len) {
    ERR_clear_error();
    int r = SSL_read(p->ssl, buf, len);
    return r > 0 ? r : p->failure(r, "TLS");
}

int tlsconn::write(const char *buf, int len) {
    ERR_clear_error();
    int r = SSL_write(p->ssl, buf, len);
    if(r > 0) return r;

    r = p->failure(r, "TLS");
    return r ? r : tlsError;
}

void tlsconn::bye() {
    ERR_clear_error();
    SSL_shutdown(p->ssl);
    ERR_clear_error();
}

static const EVP_MD *gethash(hashtype t) {
    return t == hashSHA512 ? EVP_sha512() : t == hashSHA256 ? EVP_sha256() : EVP_sha1();
}

string hashdata(hashtype t, const string &data) {
    unsigned char buf[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), buf, &len, gethash(t), 0);
    return string((char *) buf, len);
}

string hashhmac(hashtype t, const string &key, const string &data) {
    unsigned char buf[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    HMAC(gethash(t), key.data(), key.size(), (const unsigned char *) data.data(), data.size(), buf, &len);
    return string((char *) buf, len);
}

string hashpbkdf2(hashtype t, const string &password, const string &salt, int iterations) {
    unsigned char buf[EVP_MAX_MD_SIZE];
    int len = EVP_MD_size(gethash(t));
    PKCS5_PBKDF2_HMAC(password.data(), password.size(), (const unsigned char *) salt.data(), salt.size(),
	iterations, gethash(t), len, buf);
    return string((char *) buf, len);
}

string randombytes(size_t len) {
    string r(len, 0);
    return RAND_bytes((unsigned char *) &r[0], len) == 1 ? r : "";
}

#else

// -- GnuTLS ------------------------------------------------------------------

#include <gnutls/gnutls.h>
#include <gnutls/crypto.h>
#include <gnutls/x509.h>

#include <arpa/inet.h>

struct tlsconn::impl {
    gnutls_session_t session;
    string error;

    impl(): session(0) {}
    ~impl() { if(session) gnutls_deinit(session); }

    int failure(int r, const char *what);
};

static gnutls_certificate_credentials_t getcredentials() {
    static std::once_flag once;
    static gnutls_certificate_credentials_t cred = 0;

    std::call_once(once, []() {
	gnutls_global_init();
	gnutls_certificate_allocate_credentials(&cred);
	gnutls_certificate_set_x509_system_trust(cred);
    });

    return cred;
}

int tlsconn::impl::failure(int r, const char *what) {
    /* e.g. a warning alert, or a new session ticket. just go on */
    if(r == GNUTLS_E_AGAIN || r == GNUTLS_E_INTERRUPTED || !gnutls_error_is_fatal(r))
	return gnutls_record_get_direction(session) ? tlsWantWrite : tlsWantRead;

    error = string(what) + ": " + gnutls_strerror(r);
    return tlsError;
}

tlsconn::tlsconn(): p(new impl) {
}

tlsconn::~tlsconn() {
    delete p;
}

static bool isaddress(const string &name) {
    unsigned char buf[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, name.c_str(), buf) == 1 || inet_pton(AF_INET6, name.c_str(), buf) == 1;
}

bool tlsconn::start(int fd, const string &servername, bool directtls) {
    if(gnutls_init(&p->session, GNUTLS_CLIENT | GNUTLS_NONBLOCK) < 0) {
	p->session = 0;
	p->error = "cannot initialize TLS";
	return false;
    }

    gnutls_set_default_priority_append(p->session, "-VERS-TLS1.1:-VERS-TLS1.0", 0, 0);
    gnutls_credentials_set(p->session, GNUTLS_CRD_CERTIFICATE, getcredentials());
    gnutls_transport_set_int(p->session, fd);

    if(!isaddress(servername))
	gnutls_server_name_set(p->session, GNUTLS_NAME_DNS, servername.data(), servername.size());

    if(directtls) {
	gnutls_datum_t d = { (unsigned char *) "xmpp-client", 11 };
	gnutls_alpn_set_protocols(p->session, &d, 1, 0);
    }

    return true;
}

int tlsconn::handshake() {
    int r = gnutls_handshake(p->session);
    return r >= 0 ? (int) tlsOk : p->failure(r, "TLS handshake");
}

bool tlsconn::verify(const vector<string> &names, string &reason) {
    unsigned int status = 0;

    for(vector<string>::const_iterator i = names.begin(); i != names.end(); ++i) {
	if(gnutls_certificate_verify_peers3(p->session, i->c_str(), &status) < 0) {
	    reason = "no usable certificate";
	    return false;
	}

	if(!status) return true;
    }

    if(status & GNUTLS_CERT_SIGNER_NOT_FOUND) reason = "unknown issuer"; else
    if(status & GNUTLS_CERT_EXPIRED) reason = "expired"; else
    if(status & GNUTLS_CERT_NOT_ACTIVATED) reason = "not valid yet"; else
    if(status & GNUTLS_CERT_REVOKED) reason = "revoked"; else
    if(status & GNUTLS_CERT_UNEXPECTED_OWNER) reason = "issued for another name"; else
	reason = "not valid";

    return false;
}

string tlsconn::fingerprint() const {
    unsigned int n = 0;
    const gnutls_datum_t *certs = gnutls_certificate_get_peers(p->session, &n);
    if(!certs || !n) return "";
    return tohex(hashdata(hashSHA256, string((char *) certs[0].data, certs[0].size)));
}

int tlsconn::read(char *buf, int len) {
    int r = gnutls_record_recv(p->session, buf, len);
    /* many servers just close the connection */
    if(r == GNUTLS_E_PREMATURE_TERMINATION) return 0;
    return r >= 0 ? r : p->failure(r, "TLS");
}

int tlsconn::write(const char *buf, int len) {
    int r = gnutls_record_send(p->session, buf, len);
    return r >= 0 ? r : p->failure(r, "TLS");
}

void tlsconn::bye() {
    gnutls_bye(p->session, GNUTLS_SHUT_WR);
}

static gnutls_digest_algorithm_t gethash(hashtype t) {
    return t == hashSHA512 ? GNUTLS_DIG_SHA512 : t == hashSHA256 ? GNUTLS_DIG_SHA256 : GNUTLS_DIG_SHA1;
}

string hashdata(hashtype t, const string &data) {
    string r(gnutls_hash_get_len(gethash(t)), 0);
    gnutls_hash_fast(gethash(t), data.data(), data.size(), &r[0]);
    return r;
}

string hashhmac(hashtype t, const string &key, const string &data) {
    string r(gnutls_hash_get_len(gethash(t)), 0);
    gnutls_hmac_fast((gnutls_mac_algorithm_t) gethash(t), key.data(), key.size(), data.data(), data.size(), &r[0]);
    return r;
}

/* only the first block is ever needed */
string hashpbkdf2(hashtype t, const string &password, const string &salt, int iterations) {
    string u = hashhmac(t, password, salt + string("\0\0\0\1", 4)), r = u;

    for(int i = 1; i < iterations; i++) {
	u = hashhmac(t, password, u);
	for(size_t k = 0; k < r.size(); k++) r[k] ^= u[k];
    }

    return r;
}

string randombytes(size_t len) {
    string r(len, 0);
    return gnutls_rnd(GNUTLS_RND_NONCE, &r[0], len) == 0 ? r : "";
}

#endif

// -- for both ----------------------------------------------------------------

string tlsconn::error() const {
    return p->error;
}

string tohex(const string &data) {
    static const char hex[] = "0123456789abcdef";
    string r;

    for(size_t i = 0; i < data.size(); i++) {
	r += hex[(unsigned char) data[i] >> 4];
	r += hex[data[i] & 15];
    }

    return r;
}

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

string base64encode(const string &data) {
    string r;

    for(size_t i = 0; i < data.size(); i += 3) {
	unsigned long v = (unsigned char) data[i] << 16;
	if(i+1 < data.size()) v |= (unsigned char) data[i+1] << 8;
	if(i+2 < data.size()) v |= (unsigned char) data[i+2];

	r += b64[v >> 18];
	r += b64[v >> 12 & 63];
	r += i+1 < data.size() ? b64[v >> 6 & 63] : '=';
	r += i+2 < data.size() ? b64[v & 63] : '=';
    }

    return r;
}

bool base64decode(const string &text, string &data) {
    unsigned long v = 0;
    int bits = 0;

    data = "";

    for(size_t i = 0; i < text.size(); i++) {
	if(strchr(" \t\r\n", text[i])) continue;
	if(text[i] == '=') break;

	const char *c = strchr(b64, text[i]);
	if(!c || !*c) return false;

	v = (v << 6 | (c-b64)) & 0xFFFFFF;
	if((bits += 6) >= 8) {
	    bits -= 8;
	    data += (char) (v >> bits & 255);
	}
    }

    return true;
}

#endif
