# syntax=docker/dockerfile:1
# syntax directive is used to enable Docker BuildKit
#
# Build from the REPOSITORY ROOT so both apps/regular_pseudonym and libs/ are in
# the build context:
#
#   docker build -f apps/regular_pseudonym/docker/Dockerfile -t gfmodules-pseudoniemendienst-regular-pseudonym .

ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS base

ARG VIRTUAL_ENV_PATH="/opt/app/docker-venv"
ARG APP_USER="app"
ARG APP_GROUP="app"
ARG NEW_UID
ARG NEW_GID

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    POETRY_VERSION=2.3.3

# Create a non-privileged user that the app will run under.
RUN groupadd --system ${APP_GROUP} --gid=${NEW_GID} && \
    adduser \
        --disabled-password \
        --gecos "" \
        --uid ${NEW_UID} \
        --gid ${NEW_GID} \
        ${APP_USER}

# Runtime-only system dependencies
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        curl \
        openssl \
        libssl3 \
        postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Builder base stage for dependency installation
FROM base AS builder-base

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

# Create virtualenv used by runtime stages
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv ${VIRTUAL_ENV_PATH}

# Install poetry globally for builder stages
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --upgrade pip && \
    pip install poetry==${POETRY_VERSION}

# Install Python dependencies into a virtualenv
WORKDIR /src
COPY apps/regular_pseudonym/pyproject.toml apps/regular_pseudonym/poetry.lock ./apps/regular_pseudonym/
COPY libs/ ./libs/

ENV POETRY_CACHE_DIR=/tmp/poetry-cache \
    POETRY_VIRTUALENVS_CREATE=false

# Production dependencies builder (main deps only)
FROM builder-base AS builder-runtime

ARG VIRTUAL_ENV_PATH
ENV VIRTUAL_ENV="${VIRTUAL_ENV_PATH}"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH"

WORKDIR /src/apps/regular_pseudonym
RUN --mount=type=cache,target=${POETRY_CACHE_DIR} \
    poetry install --no-root --no-interaction --only main

# pip is not needed at runtime. Its vendored dependencies (urllib3, msgpack, setuptools)
# show up in image scans and lag behind the application's own pinned versions.
RUN rm -rf ${VIRTUAL_ENV}/bin/pip* ${VIRTUAL_ENV}/lib/python*/site-packages/pip ${VIRTUAL_ENV}/lib/python*/site-packages/pip-*.dist-info

# Development dependencies builder (full deps, poetry available)
FROM builder-base AS builder-dev

ARG VIRTUAL_ENV_PATH
ENV VIRTUAL_ENV="${VIRTUAL_ENV_PATH}"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH"

WORKDIR /src/apps/regular_pseudonym
RUN --mount=type=cache,target=${POETRY_CACHE_DIR} \
    poetry install --no-root --no-interaction

# Production runtime stage
FROM base AS runtime

ARG VIRTUAL_ENV_PATH

# Reuse the same virtualenv path from builder in runtime
ENV VIRTUAL_ENV="${VIRTUAL_ENV_PATH}"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH" \
    PYTHONPATH="/src/apps/regular_pseudonym"

# Remove the base image's pip; the runtime image never installs packages
RUN python -m pip uninstall -y pip

# Copy only the virtualenv — no pip, no build tools
COPY --from=builder-runtime --chown=${APP_USER}:${APP_GROUP} ${VIRTUAL_ENV} ${VIRTUAL_ENV}

# Copy only what the app needs at runtime. The app package lives at
# /src/apps/regular_pseudonym/app so that the gfprsshared path dependency
# (../../libs from apps/regular_pseudonym) resolves at install time.
COPY --chown=${APP_USER}:${APP_GROUP} apps/regular_pseudonym/app/ /src/apps/regular_pseudonym/app/
COPY --chown=${APP_USER}:${APP_GROUP} apps/regular_pseudonym/app.conf.example /src/apps/regular_pseudonym/
COPY --chown=${APP_USER}:${APP_GROUP} libs/ /src/libs/

# version.json is generated from build args so CI workspace artifacts never leak in.
# It sits next to the app package (parent.parent.parent of app/utils/version.py).
ARG RELEASE_VERSION=dev
ARG GIT_SHA=unknown
RUN echo "{\"version\": \"${RELEASE_VERSION}\", \"git_ref\": \"${GIT_SHA}\"}" > /src/apps/regular_pseudonym/version.json \
    && chown ${APP_USER}:${APP_GROUP} /src/apps/regular_pseudonym/version.json

COPY --chmod=755 apps/regular_pseudonym/docker/init.sh /usr/local/bin/init.sh
RUN ln -sf /usr/local/bin/init.sh /docker-entrypoint.sh

USER ${APP_USER}

EXPOSE 6504
WORKDIR /src/apps/regular_pseudonym

ENTRYPOINT ["/docker-entrypoint.sh"]

# Development runtime stage (extends production runtime)
FROM runtime AS dev
COPY --from=builder-dev --chown=${APP_USER}:${APP_GROUP} ${VIRTUAL_ENV} ${VIRTUAL_ENV}
RUN ${VIRTUAL_ENV}/bin/pip install poetry==${POETRY_VERSION}

# Backward-compatible default final target
FROM runtime AS final
