FROM zeek/zeek:7.2

RUN apt-get update && apt-get install -y --no-install-recommends \
      g++ cmake make git ca-certificates python3 iproute2 procps \
      libssl-dev libpcap-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN zkg autoconfig --force && \
    zkg install --force --skiptests https://github.com/FoxIO-LLC/ja4

COPY ibertex-ja4.zeek /usr/local/zeek/share/zeek/site/ibertex-ja4.zeek
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && \
    echo '@load ./ibertex-ja4' >> /usr/local/zeek/share/zeek/site/local.zeek

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
