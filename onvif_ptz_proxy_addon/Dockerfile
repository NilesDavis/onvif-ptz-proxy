ARG BUILD_FROM=python:3.12-slim
FROM ${BUILD_FROM}

ENV PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir cryptography

WORKDIR /app
COPY onvif_ptz_proxy.py /app/onvif_ptz_proxy.py
COPY run.sh /app/run.sh
RUN chmod +x /app/run.sh

CMD ["/app/run.sh"]
