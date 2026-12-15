FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      apache2 iproute2 iputils-ping \
    && a2enmod ssl http2 headers \
    && a2dissite 000-default \
    && rm -rf /var/lib/apt/lists/*

COPY ibertex-ssl.conf /etc/apache2/sites-available/ibertex-ssl.conf
COPY index.html /var/www/html/index.html
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN a2ensite ibertex-ssl && chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
