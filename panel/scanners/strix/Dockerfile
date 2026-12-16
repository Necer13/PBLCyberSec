FROM docker.io/library/python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl git docker-cli && rm -rf /var/lib/apt/lists/* \
    && which docker && docker --version \
    && pip install --no-cache-dir strix-agent

WORKDIR /reports
