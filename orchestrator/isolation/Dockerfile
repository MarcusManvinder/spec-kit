# syntax=docker/dockerfile:1
#
# Reference image for running coding agents in isolation (`sdlc isolation`).
# It holds Python 3.12 (also used by the egress proxy), git, Node.js, Claude
# Code and Spec Kit built from this checkout. Build it from the repository root:
#
#   docker build -f orchestrator/isolation/Dockerfile \
#       --build-arg CLAUDE_CODE_VERSION=<version> -t sdlc-agent .
#
# Then put the image's digest (docker images --digests, or
# docker inspect --format '{{.Id}}' sdlc-agent) in isolation.toml, so a
# re-tagged image cannot be swapped in without an approved change.

FROM python:3.12-slim-bookworm AS speckit
WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
COPY templates ./templates
COPY scripts ./scripts
COPY extensions ./extensions
COPY workflows ./workflows
COPY presets ./presets
COPY bundles ./bundles
RUN pip wheel --no-cache-dir --no-deps -w /wheels .

FROM python:3.12-slim-bookworm
# Pin this to a released version for repeatable images.
ARG CLAUDE_CODE_VERSION=latest
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates nodejs npm \
 && rm -rf /var/lib/apt/lists/*
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" && npm cache clean --force
COPY --from=speckit /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
# Agents run with a read-only root filesystem and a throwaway home; no self-updates,
# and no traffic beyond the model API (the egress proxy would refuse it anyway).
ENV DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /workspace
