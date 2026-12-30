FROM docker.io/clamav/clamav@sha256:6499b2b67d8f64e00fd994aa21d6967219f8e161b2bec0aaed091f4d7d0925f8

RUN set -eu; \
    printf 'DatabaseMirror database.clamav.net\n' > /tmp/scanner-freshclam.conf; \
    chown -R clamav:clamav /var/lib/clamav; \
    freshclam --stdout --datadir=/var/lib/clamav --config-file=/tmp/scanner-freshclam.conf; \
    chmod -R a+rX /var/lib/clamav; \
    rm /tmp/scanner-freshclam.conf

USER 1000:1000
HEALTHCHECK NONE
ENTRYPOINT ["clamd"]
CMD ["--config-file=/etc/antifraud-scanner/clamd.conf"]
