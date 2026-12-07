FROM python:3.14-slim-trixie

COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/
COPY --from=node:24-trixie-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=node:24-trixie-slim /usr/local/lib/node_modules /usr/local/lib/node_modules

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    openssh-client \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version && npx --version

ARG USERNAME=vscode
ARG USER_UID=1000
ARG USER_GID=1000

RUN existing_group="$(getent group "${USER_GID}" | cut -d: -f1 || true)" && \
    if [ -z "${existing_group}" ]; then \
      groupadd --gid "${USER_GID}" "${USERNAME}"; \
    elif [ "${existing_group}" != "${USERNAME}" ]; then \
      groupmod -n "${USERNAME}" "${existing_group}"; \
    fi && \
    existing_user="$(getent passwd "${USER_UID}" | cut -d: -f1 || true)" && \
    if [ -z "${existing_user}" ]; then \
      useradd --uid "${USER_UID}" --gid "${USER_GID}" -m -s /bin/bash "${USERNAME}"; \
    elif [ "${existing_user}" != "${USERNAME}" ]; then \
      usermod -l "${USERNAME}" -d "/home/${USERNAME}" -m "${existing_user}"; \
    fi && \
    mkdir -p /opt/lapis-mata && \
    chown "${USER_UID}:${USER_GID}" /opt/lapis-mata && \
    printf 'export PATH="/opt/lapis-mata/.venv/bin:${PATH}"\n' > /etc/profile.d/lapis-mata-venv.sh

ENV UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/lapis-mata/.venv \
    PATH="/opt/lapis-mata/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1

WORKDIR /workspaces/lapis-mata

USER ${USERNAME}
