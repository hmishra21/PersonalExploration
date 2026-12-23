/*
 * client_tls13_google.c - the tls12-hello client.c, adapted to reach a real
 * internet server (www.google.com) over TLS 1.3 with classical key exchange.
 *
 * Diff against client.c, change by change:
 *   [1] protocol pin:  TLS1_2_VERSION -> TLS1_3_VERSION (min and max)
 *   [2] trust:         demo self-signed CA_FILE -> system trust store
 *                      (SSL_CTX_set_default_verify_paths)
 *   [3] DNS:           inet_pton (IP literals only) -> getaddrinfo()
 *   [4] SNI/hostname:  "localhost" -> real hostname; default port 443
 *   [5] app data:      Google speaks HTTP, so send a minimal GET and
 *                      print the response status line instead of "Hello"
 *   [6] groups:        NO change needed - OpenSSL's default group list is
 *                      already classical (X25519 first). We just print the
 *                      negotiated group to prove it.
 *
 * Build:  make google        Run:  ./client_tls13_google [host] [port]
 *                                  (default www.google.com 443)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>              /* [3] getaddrinfo */
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>

static void die(const char *msg)
{
    fprintf(stderr, "FATAL: %s\n", msg);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* Diagnostic verify callback: same accept/reject decision as before
 * (return ok), but prints WHY and WHERE the chain fails. */
static int verify_cb(int ok, X509_STORE_CTX *xctx)
{
    if (!ok) {
        int err = X509_STORE_CTX_get_error(xctx);
        X509 *cert = X509_STORE_CTX_get_current_cert(xctx);
        char subj[256] = "?";
        if (cert)
            X509_NAME_oneline(X509_get_subject_name(cert), subj, sizeof subj);
        fprintf(stderr, "verify FAILED at depth %d: %s (%d)\n  cert: %s\n",
                X509_STORE_CTX_get_error_depth(xctx),
                X509_verify_cert_error_string(err), err, subj);
    }
    return ok;
}

int main(int argc, char **argv)
{
    const char *host = (argc > 1) ? argv[1] : "www.google.com";
    const char *port = (argc > 2) ? argv[2] : "443";

    /* --- 1. SSL_CTX in client role (unchanged) --- */
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        die("SSL_CTX_new failed");

    /* --- 2. [1] Pin the protocol to exactly TLS 1.3 --- */
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION))
        die("could not pin protocol to TLS 1.3");

    /* --- 3. [2] Verify against the SYSTEM trust store ---
     * client.c trusted one self-signed demo cert. A public server's chain
     * ends at a public root CA, which lives in the OS trust store
     * (/etc/ssl/certs on this box). SSL_VERIFY_PEER stays: without it the
     * handshake "succeeds" against ANY server = MITM hole. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_cb);
    if (SSL_CTX_set_default_verify_paths(ctx) != 1)
        die("cannot load system trust store");

    /* [6] Key-exchange groups: nothing to set. The default list is already
     * classical-first (X25519, P-256, ...). Uncomment to pin explicitly:
     *   SSL_CTX_set1_groups_list(ctx, "X25519:P-256");                   */

    /* --- 4. [3] TCP connect via getaddrinfo (hostname, not IP literal) --- */
    struct addrinfo hints = {0}, *res;
    hints.ai_family   = AF_UNSPEC;      /* IPv4 or IPv6, whatever DNS gives */
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        die("DNS resolution failed");

    int sock = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock < 0) continue;
        if (connect(sock, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(sock); sock = -1;
    }
    freeaddrinfo(res);
    if (sock < 0)
        die("TCP connect failed");

    /* --- 5. SSL object for this connection (unchanged) --- */
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);

    /* [4] SNI: which virtual host we want (Google serves many names). */
    SSL_set_tlsext_host_name(ssl, host);
    /* [4] Hostname check: the chain being valid is NOT enough - the cert
     * must be FOR this host. SSL_set1_host makes OpenSSL enforce it. */
    SSL_set1_host(ssl, host);

    /* --- 6. Handshake (unchanged call, now negotiates TLS 1.3) --- */
    if (SSL_connect(ssl) != 1)
        die("TLS handshake failed");
    printf("Handshake OK: %s, cipher suite %s\n",
           SSL_get_version(ssl), SSL_get_cipher(ssl));
    printf("Server certificate verify result: %ld (0 = OK)\n",
           SSL_get_verify_result(ssl));

    /* [6] Which key-exchange group was actually used? (expect X25519) */
    int nid = SSL_get_negotiated_group(ssl);
    printf("Key-exchange group: %s\n",
           (nid & TLSEXT_nid_unknown) ? "non-standard codepoint"
                                      : OBJ_nid2sn(nid));

    /* --- 7. [5] Application data: minimal HTTP GET instead of "Hello" --- */
    char req[256];
    snprintf(req, sizeof req,
             "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
    if (SSL_write(ssl, req, strlen(req)) <= 0)
        die("SSL_write failed");

    char buf[1024];
    int n = SSL_read(ssl, buf, sizeof buf - 1);
    if (n <= 0)
        die("SSL_read failed");
    buf[n] = '\0';
    /* print only the status line; the rest is headers + HTML */
    char *eol = strstr(buf, "\r\n");
    if (eol) *eol = '\0';
    printf("HTTP response: %s\n", buf);

    /* --- 8. Clean closure (unchanged) --- */
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    return 0;
}
