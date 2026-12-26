FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends coreutils && \
    rm -rf /var/lib/apt/lists/*

ENV PYTHONHASHSEED=random 

WORKDIR /workspace

