FROM jasonish/suricata:8.0

RUN dnf install -y iproute procps-ng python3 python3-pyyaml && dnf clean all

COPY configure_suricata.py /usr/local/bin/configure_suricata.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN python3 /usr/local/bin/configure_suricata.py && \
    chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
