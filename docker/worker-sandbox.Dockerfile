FROM python:3.12-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      jq \
      openssh-client \
      gnupg \
    && mkdir -p -m 755 /etc/apt/keyrings \
    && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
       -o /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
       > /etc/apt/sources.list.d/github-cli.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends gh \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash agent

COPY agent-cli/ /opt/clawhunt/agent-cli/
COPY harbor_kit/ /opt/clawhunt/harbor_kit/
RUN chmod +x /opt/clawhunt/agent-cli/*.py /opt/clawhunt/harbor_kit/*.py /opt/clawhunt/harbor_kit/*.sh

USER agent
WORKDIR /workspace
ENV PATH="/opt/clawhunt/agent-cli:/opt/clawhunt/harbor_kit:${PATH}"
CMD ["bash"]
