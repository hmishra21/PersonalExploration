/ # ls -l /etc/ssl/certs/ca-certificates.crt
-rw-r--r--    1 root     root         10496 Apr  5  2011 /etc/ssl/certs/ca-certificates.crt
/ # cd /data/PQc_SL22/
/data/PQc_SL22 # export SSL_CERT_FILE= /etc/ssl/certs/ca-certificates.crt
/bin/sh: export: /etc/ssl/certs/ca-certificates.crt: bad variable name
/data/PQc_SL22 # export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
/data/PQc_SL22 # ./PQC_SLI22
verify FAILED at depth 2: unable to get local issuer certificate (20)
  cert: /C=US/O=Google Trust Services LLC/CN=GTS Root R1
FATAL: TLS handshake failed
202040977F000000:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate verify failed:../openssl-3.0.14/ssl/statem/statem_clnt.c:1889:
/data/PQc_SL22 #
