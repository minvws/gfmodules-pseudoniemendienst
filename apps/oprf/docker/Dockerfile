# syntax=docker/dockerfile:1
# syntax directive is used to enable Docker BuildKit
#
# Build from the REPOSITORY ROOT so both apps/oprf and libs/ are in the
# build context:
#
#   docker build -f apps/oprf/docker/Dockerfile -t gfmodules-pseudoniemendienst-oprf .

ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS base

ARG PROJECT_DIR="/src"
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
        libsodium23 \
        postgresql-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR ${PROJECT_DIR}

# Builder base stage for compilation and dependency installation
FROM base AS builder-base

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
        pkg-config \
        libssl-dev \
        libsodium-dev \
        build-essential \
        swig \
    && rm -rf /var/lib/apt/lists/*

# Create virtualenv used by runtime stages
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv ${VIRTUAL_ENV_PATH}

# Install poetry globally for builder stages
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --upgrade pip && \
    pip install poetry==${POETRY_VERSION}

# Compile liboprf, pinned to the commit of tag v0.9.4: a tag can be moved, a commit hash cannot
ARG LIBOPRF_COMMIT=ba45204806daeb5b1b249d7b35ca0035cba3d641
WORKDIR /liboprf
RUN git init -q . && \
    git fetch --depth 1 https://github.com/stef/liboprf.git "${LIBOPRF_COMMIT}" && \
    git checkout -q FETCH_HEAD && \
    test "$(git rev-parse HEAD)" = "${LIBOPRF_COMMIT}" && \
    cd src && \
    make

# Install Python dependencies into a virtualenv
WORKDIR /src
COPY apps/oprf/pyproject.toml apps/oprf/poetry.lock ./apps/oprf/
COPY libs/ ./libs/

ENV POETRY_CACHE_DIR=/tmp/poetry-cache \
    POETRY_VIRTUALENVS_CREATE=false

# Production dependencies builder (main deps only)
FROM builder-base AS builder-runtime

ARG VIRTUAL_ENV_PATH
ENV VIRTUAL_ENV="${VIRTUAL_ENV_PATH}"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH"

WORKDIR /src/apps/oprf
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

WORKDIR /src/apps/oprf
RUN --mount=type=cache,target=${POETRY_CACHE_DIR} \
    poetry install --no-root --no-interaction

# Production runtime stage
FROM base AS runtime

ARG VIRTUAL_ENV_PATH

# Copy compiled libraries
COPY --from=builder-runtime /liboprf/src/noise_xk/lib*.so /usr/local/lib/
COPY --from=builder-runtime /liboprf/src/lib*.so /usr/local/lib/
RUN ldconfig

# Reuse the same virtualenv path from builder in runtime
ENV VIRTUAL_ENV="${VIRTUAL_ENV_PATH}"
ENV PATH="${VIRTUAL_ENV}/bin:$PATH" \
    PYTHONPATH="/src/apps/oprf"

# Remove the base image's pip; the runtime image never installs packages
RUN python -m pip uninstall -y pip

# Copy only the virtualenv — no pip, no build tools
COPY --from=builder-runtime --chown=${APP_USER}:${APP_GROUP} ${VIRTUAL_ENV} ${VIRTUAL_ENV}

# Copy only what the app needs at runtime. The app package lives at
# /src/apps/oprf/app so that the gfprsshared path dependency
# (../../libs from apps/oprf) resolves at install time.
COPY --chown=${APP_USER}:${APP_GROUP} apps/oprf/app/ /src/apps/oprf/app/
COPY --chown=${APP_USER}:${APP_GROUP} apps/oprf/app.conf.example /src/apps/oprf/
COPY --chown=${APP_USER}:${APP_GROUP} libs/ /src/libs/

# version.json is generated from build args so CI workspace artifacts never leak in.
# It sits next to the app package (parent.parent.parent of app/utils/version.py).
ARG RELEASE_VERSION=dev
ARG GIT_SHA=unknown
RUN echo "{\"version\": \"${RELEASE_VERSION}\", \"git_ref\": \"${GIT_SHA}\"}" > /src/apps/oprf/version.json \
    && chown ${APP_USER}:${APP_GROUP} /src/apps/oprf/version.json

COPY --chmod=755 apps/oprf/docker/init.sh /usr/local/bin/init.sh
RUN ln -sf /usr/local/bin/init.sh /docker-entrypoint.sh

USER ${APP_USER}

EXPOSE 6505
WORKDIR /src/apps/oprf

ENTRYPOINT ["/docker-entrypoint.sh"]

# Development runtime stage (extends production runtime)
FROM runtime AS dev
COPY --from=builder-dev --chown=${APP_USER}:${APP_GROUP} ${VIRTUAL_ENV} ${VIRTUAL_ENV}
RUN ${VIRTUAL_ENV}/bin/pip install poetry==${POETRY_VERSION}

# Backward-compatible default final target
FROM runtime AS final
