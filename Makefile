CC      = gcc
CFLAGS  = -Wall -Wextra -O2
LDLIBS  = -lcurl -lssl -lcrypto

all: pqc_curl pqc_curl_post

pqc_curl: pqc_curl.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f pqc_curl pqc_curl_post

pqc_curl_post: pqc_curl_post.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)
