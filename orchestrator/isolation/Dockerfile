# syntax=docker/dockerfile:1
#
# Reference image for running coding agents in isolation (`sdlc isolation`).
# It holds Python 3.12 (also used by the egress proxy), git, Node.js, Claude
# Code, and Spec Kit installed from https://github.com/MarcusManvinder/spec-kit.
#
# Build it at the same Spec Kit commit as the host's `specify` (see
# `sdlc doctor`, or the commit you installed with `uv tool install`):
#
#   docker build orchestrator/isolation \
#       --build-arg SPEC_KIT_REF=<commit> \
#       --build-arg CLAUDE_CODE_VERSION=<version> -t sdlc-agent
#
# Then put the image's digest (docker images --digests sdlc-agent) in
# isolation.toml, so a re-tagged image cannot be swapped in without an
# approved change. `sdlc isolation check` confirms that the image's Spec Kit
# comes from the fork and matches the host's.

FROM python:3.12-slim-bookworm
ARG SPEC_KIT_REPO=https://github.com/MarcusManvinder/spec-kit.git
# A commit SHA (best) or tag. A branch name such as main gives a different image each build.
ARG SPEC_KIT_REF=main
# Pin this to a released version for repeatable images.
ARG CLAUDE_CODE_VERSION=latest
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates nodejs npm \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "specify-cli @ git+${SPEC_KIT_REPO}@${SPEC_KIT_REF}"
RUN npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" && npm cache clean --force
# Agents run with a read-only root filesystem and a throwaway home; no self-updates,
# and no traffic beyond the model API (the egress proxy would refuse it anyway).
ENV DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /workspace
