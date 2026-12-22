/*
 * pqc_curl.c - "ping" an HTTPS endpoint with libcurl, forcing TLS 1.3 and
 *              requesting post-quantum key exchange (ML-KEM-768) first.
 *
 * This demonstrates the LAYERED architecture from the README/TCU doc:
 *
 *   this app --> libcurl (HTTP) --> libssl (TLS 1.3) --> EVP --> pqcprov.so
 *
 * The app contains no TLS handshake code at all; it only *configures* the
 * stack (protocol floor + preferred groups) and then asks curl for a page.
 *
 * REALITY CHECK for google.com:
 *   Google deploys the HYBRID group X25519MLKEM768. Our provider on
 *   OpenSSL 3.0.2 registers only the PURE group MLKEM768, which public
 *   servers do not enable. So against google.com the handshake is offered
 *   PQC-first and the server falls back to classical X25519 (one extra
 *   round trip via HelloRetryRequest). Against a server that *does* speak
 *   pure MLKEM768 (e.g. a local `openssl s_server -www -groups MLKEM768`),
 *   the SAME binary negotiates full PQC. The printed "negotiated group"
 *   is the ground truth either way.
 *
 * Build:  make
 * Run:    export OPENSSL_CONF=/home/shubham/Project/HSM/openssl-pqc-tls-provider/pqcprov.cnf
 *         ./pqc_curl https://www.google.com
 *         ./pqc_curl https://localhost:4443 ../certs/server.crt   (local PQC demo)
 */
#include <stdio.h>
#include <string.h>
#include <curl/curl.h>
#include <openssl/ssl.h>

/* PQC first, classical fallback. Against a PQC-only lab server you could
 * pass just "MLKEM768" to forbid fallback entirely. */
#define GROUPS "MLKEM768:X25519:P-256"

/*
 * libcurl hides the SSL_CTX, but offers this hook: called once per
 * connection, right after curl creates the SSL_CTX and before the
 * handshake. This is the supported way to apply OpenSSL settings curl
 * has no option for. (For groups specifically, curl >= 7.73 also has
 * CURLOPT_SSL_EC_CURVES - see README notes.)
 */
static CURLcode sslctx_cb(CURL *curl, void *sslctx, void *arg)
{
    (void)curl; (void)arg;
    SSL_CTX *ctx = (SSL_CTX *)sslctx;

    if (SSL_CTX_set1_groups_list(ctx, GROUPS) != 1) {
        fprintf(stderr, "FATAL: groups '%s' not available - is pqcprov "
                        "loaded? (check OPENSSL_CONF)\n", GROUPS);
        return CURLE_SSL_CIPHER;   /* abort the connection */
    }
    return CURLE_OK;
}

/* Swallow the response body; we only care about the handshake + status. */
static size_t sink(char *p, size_t sz, size_t n, void *u)
{
    (void)p; (void)u;
    return sz * n;
}

/*
 * Report the negotiated key-exchange group. CURLINFO_TLS_SSL_PTR is only
 * valid WHILE the transfer runs, so we read it from the header callback
 * (fires on the first response header, connection guaranteed live), not
 * after curl_easy_perform() returns.
 */
static int reported = 0;
static size_t header_cb(char *p, size_t sz, size_t n, void *userdata)
{
    CURL *curl = (CURL *)userdata;
    (void)p;
    if (!reported) {
        reported = 1;
        struct curl_tlssessioninfo *tls = NULL;
        if (curl_easy_getinfo(curl, CURLINFO_TLS_SSL_PTR, &tls) == CURLE_OK &&
            tls && tls->backend == CURLSSLBACKEND_OPENSSL && tls->internals) {
            SSL *ssl = (SSL *)tls->internals;
            int gid  = SSL_get_negotiated_group(ssl);
            const char *g = SSL_group_to_name(ssl, gid);
            printf("Handshake: %s, cipher %s, key-exchange group %s%s\n",
                   SSL_get_version(ssl), SSL_get_cipher(ssl),
                   g ? g : "unknown",
                   (g && strstr(g, "MLKEM")) ? "  <-- POST-QUANTUM"
                                             : "  <-- classical fallback");
        }
    }
    return sz * n;
}

int main(int argc, char **argv)
{
    const char *url    = (argc > 1) ? argv[1] : "https://www.google.com";
    const char *cafile = (argc > 2) ? argv[2] : NULL;  /* for the local demo */

    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL *curl = curl_easy_init();
    if (!curl) { fprintf(stderr, "curl_easy_init failed\n"); return 1; }

    curl_easy_setopt(curl, CURLOPT_URL, url);

    /* --- Force TLS 1.3 (both floor and ceiling) --- */
    curl_easy_setopt(curl, CURLOPT_SSLVERSION,
                     (long)(CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3));

    /* --- Inject the PQC group preference into curl's SSL_CTX --- */
    curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, sslctx_cb);

    /* --- Verification stays ON (curl's default; never disable it). ---
     * For the local demo we point the trust store at our demo cert. */
    if (cafile)
        curl_easy_setopt(curl, CURLOPT_CAINFO, cafile);

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sink);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, curl);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    printf("Connecting to %s (TLS 1.3, groups offered: %s)\n", url, GROUPS);
    CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        fprintf(stderr, "FAILED: %s\n", curl_easy_strerror(rc));
        curl_easy_cleanup(curl);
        return 1;
    }

    /* --- Report what actually happened (group was printed by header_cb) --- */
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    printf("HTTP status: %ld\n", http_code);

    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return 0;
}
