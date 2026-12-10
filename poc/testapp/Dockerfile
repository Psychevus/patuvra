# Test image for acceptance tests. Built in the PoC VM to stand in for CI.
FROM docker.io/library/python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
ARG APP_VERSION=dev
ARG FAIL_HEALTH=0
ENV APP_VERSION=${APP_VERSION} FAIL_HEALTH=${FAIL_HEALTH} PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN mkdir -p /data && chown 10001:10001 /data
COPY server.py /app/server.py
USER 10001:10001
EXPOSE 8080
CMD ["python", "/app/server.py"]
