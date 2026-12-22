# libcurl Walkthrough: pqc_curl.c Line by Line

*A from-scratch introduction to libcurl, followed by a line-by-line
explanation of `pqc_curl.c` — the sample that fetches an HTTPS page over
TLS 1.3 with ML-KEM-768 offered first.*

---

# Part 1: How libcurl works

## The mental model

libcurl's "easy" API has essentially **five functions**. Every libcurl
program ever written is this skeleton:

```c
curl_global_init(CURL_GLOBAL_DEFAULT);      /* 1. once per program  */
CURL *curl = curl_easy_init();              /* 2. create a handle   */
curl_easy_setopt(curl, OPTION, value);      /* 3. configure it (xN) */
CURLcode rc = curl_easy_perform(curl);      /* 4. DO the transfer   */
curl_easy_getinfo(curl, INFO, &out);        /* 5. ask what happened */
curl_easy_cleanup(curl);                    /*    free the handle   */
curl_global_cleanup();
```

The key idea: a **`CURL *` handle is a bag of settings describing one
transfer**. You don't call "connect", "send_request", "read_response" — you
*describe* the transfer with many `curl_easy_setopt()` calls (which URL,
which TLS version, where to put the body...), and then `curl_easy_perform()`
executes the whole thing: DNS lookup, TCP connect, TLS handshake, sending
the HTTP request, receiving the response, following redirects. One blocking
call does everything. Compare with the hand-written samples in
`tls12-hello/` and `tls13-mlkem768-hello/`, where *we* did each of those
steps — that is precisely the layer libcurl saves you.

`curl_easy_setopt` is deliberately generic: `(handle, WHICH_OPTION, value)`,
where the value's type depends on the option — a string for `CURLOPT_URL`, a
`long` for numeric options, a function pointer for callbacks. There are
~300 options; a typical program uses five or ten.

## Callbacks: how data gets out of curl

`curl_easy_perform()` receives the response body — but **where does it put
it?** By default, stdout. Almost nobody wants that, so curl lets you register
a **callback**: a function *you* write, that *curl* calls, every time a chunk
of data arrives:

```c
static size_t my_writer(char *data, size_t size, size_t nmemb, void *userdata)
{
    /* curl calls this with each chunk of the response body.
       data       = the bytes
       size*nmemb = how many bytes (historical quirk: always multiply)
       userdata   = whatever YOU registered with CURLOPT_WRITEDATA
       MUST return size*nmemb, or curl treats it as "abort the transfer". */
    return size * nmemb;
}

curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, my_writer);
curl_easy_setopt(curl, CURLOPT_WRITEDATA, some_pointer);  /* -> userdata */
```

This is "inversion of control": you hand curl a function pointer, and during
`perform()` curl calls *up* into your code. `pqc_curl.c` uses three
callbacks: one for the body, one for headers, one for TLS setup.

The `userdata` / `CURLOPT_*DATA` pairing is how you smuggle your own context
(a buffer, a file handle, the curl handle itself) into a callback without
global variables — curl passes the pointer through, untouched.

That is genuinely all of libcurl you need. Now the file.

---

# Part 2: pqc_curl.c, line by line

## The includes and the groups string

```c
#include <curl/curl.h>      /* all of libcurl's API */
#include <openssl/ssl.h>    /* only needed because we reach BELOW curl:
                               SSL_CTX_set1_groups_list, SSL_get_negotiated_group */

#define GROUPS "MLKEM768:X25519:P-256"
```

A normal libcurl app includes only `curl/curl.h`. We include OpenSSL's
header *only* because this demo pokes through curl's abstraction to
configure and inspect the TLS layer. The `GROUPS` string is the key-exchange
preference list, best-first: "try post-quantum ML-KEM-768; if the server
can't, fall back to classical X25519, then P-256."

## Callback 1: `sslctx_cb` — configuring TLS curl has no option for

```c
static CURLcode sslctx_cb(CURL *curl, void *sslctx, void *arg)
{
    (void)curl; (void)arg;
    SSL_CTX *ctx = (SSL_CTX *)sslctx;
```

The problem this solves: **curl creates the `SSL_CTX` internally** — you
never see it, so you can't call `SSL_CTX_set1_groups_list()` on it... unless
you use `CURLOPT_SSL_CTX_FUNCTION`, curl's official escape hatch. Curl
promises: *after* I create the `SSL_CTX` for a connection and *before* the
handshake starts, I'll call your function and hand you the context as a
`void *`.

Why `void *`? Because curl supports many TLS backends (OpenSSL, GnuTLS,
SChannel...), so its header can't mention the type `SSL_CTX` — it passes an
opaque pointer and *you* cast it, because you know this build is
OpenSSL-backed (`curl --version` says so). The `(void)curl; (void)arg;`
lines are just "I'm deliberately not using these parameters" — they silence
compiler warnings, nothing more. (`arg` would be a user pointer registered
via `CURLOPT_SSL_CTX_DATA`; we don't need one.)

```c
    if (SSL_CTX_set1_groups_list(ctx, GROUPS) != 1) {
        fprintf(stderr, "FATAL: groups '%s' not available ...");
        return CURLE_SSL_CIPHER;   /* abort the connection */
    }
    return CURLE_OK;
}
```

Exactly the call from the hand-written TLS 1.3 sample — same function, same
purpose — just applied to curl's context instead of our own. The return
value is a contract: `CURLE_OK` means "proceed with the handshake"; any
error code makes curl abort the connection, and that code becomes
`curl_easy_perform()`'s return value. So if pqcprov isn't loaded (groups
string rejected), we fail loudly *before* any network traffic.

## Callback 2: `sink` — discarding the body on purpose

```c
static size_t sink(char *p, size_t sz, size_t n, void *u)
{
    (void)p; (void)u;
    return sz * n;
}
```

The write callback, minimal form: do nothing with the data, but return
`sz * n` ("yes, I consumed all of it"). Without this, google's HTML homepage
would spew across the terminal. Returning anything *other* than `sz * n` is
the abort signal — which is why even a discard function must do the
multiplication.

## Callback 3: `header_cb` — inspecting the live TLS connection

```c
static int reported = 0;
static size_t header_cb(char *p, size_t sz, size_t n, void *userdata)
{
    CURL *curl = (CURL *)userdata;
```

Curl calls the header callback **once per response header line**
("HTTP/2 200", "content-type: ...", ...). We don't care about the headers at
all — we're using this callback for its *timing*: it fires **while the
connection is open, right after the handshake succeeded**. That matters
because of a real gotcha found while testing: `CURLINFO_TLS_SSL_PTR` (below)
is only valid *during* the transfer; after `curl_easy_perform()` returns it
came back NULL. The header callback is the earliest clean hook that runs
mid-transfer.

`reported` is a guard so we print once, not once per header line (google
sends ~20 of them). And here is the `userdata` trick in action: in `main` we
registered `CURLOPT_HEADERDATA, curl` — the handle itself — so the callback
can call `curl_easy_getinfo` on it.

```c
        struct curl_tlssessioninfo *tls = NULL;
        if (curl_easy_getinfo(curl, CURLINFO_TLS_SSL_PTR, &tls) == CURLE_OK &&
            tls && tls->backend == CURLSSLBACKEND_OPENSSL && tls->internals) {
            SSL *ssl = (SSL *)tls->internals;
```

`curl_easy_getinfo` is `setopt`'s mirror: extract information.
`CURLINFO_TLS_SSL_PTR` fills a small struct with two fields: `backend`
(which TLS library this build uses) and `internals` (a `void *` to that
library's connection object — for OpenSSL, the live `SSL *`). We check
`backend == CURLSSLBACKEND_OPENSSL` before casting, because casting a
GnuTLS session to `SSL *` would crash — defensive, since this code might
someday run against a differently-built libcurl.

```c
            int gid  = SSL_get_negotiated_group(ssl);
            const char *g = SSL_group_to_name(ssl, gid);
            printf("... key-exchange group %s%s\n", g ? g : "unknown",
                   (g && strstr(g, "MLKEM")) ? "  <-- POST-QUANTUM"
                                             : "  <-- classical fallback");
```

Identical introspection to the hand-written client: which group did the
handshake *actually* use? `strstr(g, "MLKEM")` checks whether the group name
contains "MLKEM" to pick the label — this line is the sample's whole
truth-telling mechanism, distinguishing real PQC from silent fallback.

```c
    return sz * n;    /* same contract as every curl data callback */
```

## main(): the skeleton, filled in

```c
    const char *url    = (argc > 1) ? argv[1] : "https://www.google.com";
    const char *cafile = (argc > 2) ? argv[2] : NULL;
```

Standard C argument handling: `argv[1]` = URL if given, `argv[2]` = an
optional CA file (used only for the local `s_server` demo, whose self-signed
cert the system trust store doesn't know).

```c
    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL *curl = curl_easy_init();
```

`global_init` once per program (initializes libcurl's internals and, notably,
its TLS backend); `easy_init` creates the transfer handle. **Side effect
relevant to us:** initializing the OpenSSL backend triggers OpenSSL's
implicit config load — this is the moment `OPENSSL_CONF` → `pqcprov.cnf` →
`pqcprov.so` happens. No provider code in this file, yet the provider loads.

```c
    curl_easy_setopt(curl, CURLOPT_URL, url);
```

The one mandatory option. Everything the raw TLS samples did manually is
*implied* by the URL: `https` → do TLS, hostname → DNS + SNI + hostname
verification, no port → 443.

```c
    curl_easy_setopt(curl, CURLOPT_SSLVERSION,
                     (long)(CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3));
```

Curl's version pinning: one bitfield instead of OpenSSL's two calls. Low
bits = minimum (`TLSv1_3`), high bits = maximum (`MAX_TLSv1_3`). OR-ing them
pins min = max = 1.3 — the exact equivalent of our
`SSL_CTX_set_min/max_proto_version` pair. The `(long)` cast matters:
`setopt` is variadic, so numeric options **must** be passed as `long`.

```c
    curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, sslctx_cb);
```

Registers callback 1. We pass the function *name* — in C that is a function
pointer; curl stores it and calls it later. This is the single line that
makes the transfer PQC-capable.

```c
    if (cafile)
        curl_easy_setopt(curl, CURLOPT_CAINFO, cafile);
```

`CURLOPT_CAINFO` = "use this file as the trust store" — the equivalent of
`SSL_CTX_load_verify_locations`. When absent, curl uses the system CA
bundle, which is how the google.com run verifies. What we **don't** do is
set `CURLOPT_SSL_VERIFYPEER, 0L` — curl verifies by default, and turning
that off is the libcurl version of the classic TLS hole from the README.

```c
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, sink);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, curl);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
```

Register callbacks 2 and 3; `HEADERDATA` sets what arrives as `header_cb`'s
`userdata` (the handle itself, as explained). `FOLLOWLOCATION` makes curl
follow HTTP redirects automatically (google.com loves redirecting) — `1L`
is "true" as a long.

```c
    CURLcode rc = curl_easy_perform(curl);
```

**The entire transfer happens inside this one call**: DNS → TCP → TLS
handshake (curl creates the `SSL_CTX`, calls `sslctx_cb`, handshakes —
ML-KEM keygen/decapsulation run inside pqcprov here) → sends
`GET / HTTP/1.1` → response headers arrive (`header_cb` fires, prints the
group) → body arrives (`sink` discards it) → returns. `CURLE_OK` (0) on
success; otherwise `curl_easy_strerror(rc)` converts the code to English.

```c
    long http_code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    printf("HTTP status: %ld\n", http_code);

    curl_easy_cleanup(curl);     /* frees the handle + pooled connections */
    curl_global_cleanup();       /* mirror of global_init */
```

Post-transfer introspection (the HTTP status code), then teardown — the same
discipline as `SSL_free`/`SSL_CTX_free` in the raw samples.

---

# The one-paragraph takeaway

Map this file onto the README's 8 steps and the point of the layering is
visible: steps 4–8 (sockets, SSL objects, handshake, read/write, shutdown)
have **vanished into `curl_easy_perform()`**; steps 1–3 (context, version
pinning, verification, groups) survive as **`setopt` configuration**. An
HTTP library doesn't eliminate TLS decisions — it eliminates TLS
*mechanics*. The decisions (which versions, which groups, what to trust) are
still yours, which is exactly why a TCU platform team wraps even *this*
layer in named profiles, so that 100 app developers don't each make them.

---

# Part 3: pqc_curl_post.c — POST with a JSON body

The second program in this directory does the TCU-style transfer: POST a
JSON telemetry record to a REST backend over the same PQC-first TLS 1.3.
Verified output against https://httpbin.org/post (a public echo service):

```
POST https://httpbin.org/post
Body: {"device":"tcu-demo-001","type":"telemetry","speed_kmh":87,...}
Handshake: TLSv1.3, cipher TLS_AES_256_GCM_SHA384, key-exchange group x25519  <-- classical fallback
HTTP status: 200
Response (629 bytes):
{ ... "json": { "battery_pct": 64, "device": "tcu-demo-001", ... } }
```

The TLS parts (`sslctx_cb`, `header_cb`, version pinning) are identical to
`pqc_curl.c` — only the HTTP semantics change. Three new concepts:

## 1. Attaching a body: `CURLOPT_POSTFIELDS`

```c
curl_easy_setopt(curl, CURLOPT_POSTFIELDS, JSON_BODY);
```

One option does three things: attaches the body, switches the method from
GET to POST, and sets `Content-Length`. Two traps worth knowing:

- **curl does NOT copy the string.** The pointer must stay valid until
  `curl_easy_perform()` returns. For a buffer you're about to free or
  rebuild, use `CURLOPT_COPYPOSTFIELDS`, which makes curl take a copy.
- Binary bodies need `CURLOPT_POSTFIELDSIZE` first (otherwise curl uses
  `strlen`, which stops at the first NUL byte).

## 2. Custom headers: `curl_slist` + `CURLOPT_HTTPHEADER`

```c
struct curl_slist *hdrs = NULL;
hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
hdrs = curl_slist_append(hdrs, "Accept: application/json");
curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
...
curl_slist_free_all(hdrs);   /* after perform(), not before */
```

Why mandatory here: without it curl sends
`Content-Type: application/x-www-form-urlencoded` (the HTML-form default),
and a JSON API will reject or misparse the body — a classic
"works in Postman, fails in my code" bug. `curl_slist` is curl's minimal
linked-list type; each `append` returns the new head, and the whole list is
freed in one call *after* the transfer (curl reads it during `perform`).
The echoed `"headers"` block in httpbin's response is the proof the header
went out.

## 3. Capturing the response: the real write-callback pattern

`pqc_curl.c`'s `sink` threw the body away. The POST sample shows the pattern
you'll actually reuse — grow a heap buffer, carried through `userdata`:

```c
struct membuf { char *data; size_t len; };

static size_t write_to_membuf(char *chunk, size_t sz, size_t n, void *userdata)
{
    struct membuf *m = (struct membuf *)userdata;
    size_t add = sz * n;
    char *grown = realloc(m->data, m->len + add + 1);
    if (!grown) return 0;                 /* != sz*n -> abort transfer */
    m->data = grown;
    memcpy(m->data + m->len, chunk, add);
    m->len += add;
    m->data[m->len] = '\0';               /* keep it printable */
    return add;
}

struct membuf resp = {0};
curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_to_membuf);
curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
```

Points to notice:

- The body arrives in **multiple chunks, in order** — the callback may fire
  many times for one response; never assume one call = whole body.
- The struct travels via `CURLOPT_WRITEDATA` → `userdata`, so the code works
  with several concurrent handles and needs **no globals** (unlike the
  deliberately-lazy `reported` flag in the header callback).
- `return 0` on `realloc` failure aborts the transfer cleanly — the
  "return exactly `sz*n` or curl aborts" contract used as an error path.
- The `+ 1` and `'\0'` make the buffer a valid C string, ready for
  `printf` or a JSON parser (cJSON/jansson — in a real app, build
  `JSON_BODY` with one too instead of a string literal).
- Caller frees: `free(resp.data)` after use.

---

# Appendix: where to go next with libcurl

- **Reusing a handle:** keep the `CURL *` and call `perform()` again — curl
  pools connections, so repeat requests skip TCP+TLS setup (session reuse).
- **Client certificates (mTLS):** `CURLOPT_SSLCERT` / `CURLOPT_SSLKEY`; with
  an HSM, `CURLOPT_SSLENGINE` (legacy) or a provider underneath.
- **Many parallel transfers:** the "multi" API (`curl_multi_*`) — same
  options, event-driven, one thread.
- **Debugging:** `CURLOPT_VERBOSE, 1L` prints the full handshake and HTTP
  conversation to stderr — the first thing to turn on when anything fails.
