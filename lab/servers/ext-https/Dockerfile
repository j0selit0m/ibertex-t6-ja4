FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY server.py /app/server.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 443
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
