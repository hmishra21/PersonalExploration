/*
 * pqc_curl_post.c - POST a JSON body over TLS 1.3 (ML-KEM-768 offered first)
 *                   and capture the server's JSON reply into memory.
 *
 * The TCU-style transfer: an app sends a telemetry record to a REST backend.
 * New libcurl concepts vs. pqc_curl.c:
 *
 *   1. CURLOPT_POSTFIELDS        - attach a request body (turns GET into POST)
 *   2. curl_slist / CURLOPT_HTTPHEADER - set "Content-Type: application/json"
 *   3. a REAL write callback     - grow a buffer with the response, passed
 *                                  through userdata (no globals)
 *
 * Default target is https://httpbin.org/post, a public echo service that
 * replies with JSON describing what it received - ideal for verification.
 *
 * Build:  make
 * Run:    . ./env.sh                 # OPENSSL_CONF -> pqcprov.cnf
 *         ./pqc_curl_post                       # -> httpbin.org
 *         ./pqc_curl_post <url> [cafile]        # -> your own endpoint
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <openssl/ssl.h>

#define GROUPS "MLKEM768:X25519:P-256"

/* The JSON payload. In a real app you would build this with a JSON library
 * (cJSON, jansson); a fixed string keeps the curl mechanics in focus. */
static const char *JSON_BODY =
    "{"
    "\"device\":\"tcu-demo-001\","
    "\"type\":\"telemetry\","
    "\"speed_kmh\":87,"
    "\"battery_pct\":64,"
    "\"fix\":{\"lat\":28.6139,\"lon\":77.2090}"
    "}";

/* ---- TLS: same PQC-first group injection as pqc_curl.c ---- */
static CURLcode sslctx_cb(CURL *curl, void *sslctx, void *arg)
{
    (void)curl; (void)arg;
    if (SSL_CTX_set1_groups_list((SSL_CTX *)sslctx, GROUPS) != 1) {
        fprintf(stderr, "FATAL: groups '%s' not available - check OPENSSL_CONF\n",
                GROUPS);
        return CURLE_SSL_CIPHER;
    }
    return CURLE_OK;
}

/* ---- Response capture: the canonical "grow a memory buffer" callback ---- */
/* curl delivers the body in chunks, in order, possibly many times. We append
 * each chunk to a heap buffer. The struct travels via userdata, so this works
 * with several concurrent handles - no global state. */
struct membuf {
    char  *data;
    size_t len;
};

static size_t write_to_membuf(char *chunk, size_t sz, size_t n, void *userdata)
{
    struct membuf *m = (struct membuf *)userdata;
    size_t add = sz * n;

    char *grown = realloc(m->data, m->len + add + 1);
    if (!grown)
        return 0;               /* != sz*n -> curl aborts the transfer */
    m->data = grown;
    memcpy(m->data + m->len, chunk, add);
    m->len += add;
    m->data[m->len] = '\0';     /* keep it printable as a C string */
    return add;                 /* "consumed everything" */
}

/* ---- Print the negotiated group while the connection is live ---- */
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
            const char *g = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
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
    const char *url    = (argc > 1) ? argv[1] : "https://httpbin.org/post";
    const char *cafile = (argc > 2) ? argv[2] : NULL;
    struct membuf resp = {0};

    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL *curl = curl_easy_init();
    if (!curl) { fprintf(stderr, "curl_easy_init failed\n"); return 1; }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION,
                     (long)(CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3));
    curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, sslctx_cb);
    if (cafile)
        curl_easy_setopt(curl, CURLOPT_CAINFO, cafile);

    /* --- The POST itself --------------------------------------------- */
    /* Attaching a body implicitly switches the method from GET to POST.
     * curl does NOT copy the string: it must stay alive until perform()
     * returns (use CURLOPT_COPYPOSTFIELDS to have curl copy it). It also
     * sets Content-Length for us. */
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, JSON_BODY);

    /* Without this header, curl defaults to
     * "Content-Type: application/x-www-form-urlencoded" and a JSON API
     * would reject or misparse the body. curl_slist is curl's tiny
     * linked-list type for header lines; always free it afterwards. */
    struct curl_slist *hdrs = NULL;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    hdrs = curl_slist_append(hdrs, "Accept: application/json");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);

    /* --- Capture the response body into resp ------------------------- */
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_to_membuf);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);       /* -> userdata */

    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, curl);

    printf("POST %s\nBody: %s\n", url, JSON_BODY);
    CURLcode rc = curl_easy_perform(curl);

    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

    if (rc != CURLE_OK) {
        fprintf(stderr, "FAILED: %s\n", curl_easy_strerror(rc));
    } else {
        printf("HTTP status: %ld\n", http_code);
        printf("Response (%zu bytes):\n%s\n", resp.len,
               resp.data ? resp.data : "(empty)");
    }

    curl_slist_free_all(hdrs);     /* free the header list */
    free(resp.data);               /* free the captured body */
    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return rc == CURLE_OK ? 0 : 1;
}
