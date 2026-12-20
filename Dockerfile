FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Install pinned uv, official google-colab-cli 0.8.1 + keyrings.alt, and official gwscli binary
RUN pip install --no-cache-dir "uv==0.13.14" "google-colab-cli==0.8.1" "keyrings.alt==5.0.2" \
    && curl -fsSL -o /usr/local/bin/gwscli https://dl.google.com/workspace-cli/linux/gwscli \
    && chmod 755 /usr/local/bin/gwscli

# Dedicated non-root service accounts (shared group for SQLite state + files)
RUN groupadd --gid 10000 gpuserv \
    && useradd --uid 10001 --gid 10000 --home-dir /nonexistent --shell /usr/sbin/nologin gpuapi \
    && useradd --uid 10002 --gid 10000 --home-dir /var/lib/gpu-agent-worker --shell /usr/sbin/nologin gpuworker

WORKDIR /opt/gpu-agent-mcp
COPY pyproject.toml uv.lock README.md config.example.toml ./
COPY src ./src

RUN uv sync --frozen --no-dev \
    && mkdir -p /var/lib/gpu-agent-mcp/state /var/lib/gpu-agent-mcp/files /var/lib/gpu-agent-worker \
    && chown -R gpuapi:gpuserv /var/lib/gpu-agent-mcp \
    && chmod -R 2770 /var/lib/gpu-agent-mcp \
    && chown -R gpuworker:gpuserv /var/lib/gpu-agent-worker \
    && chmod 700 /var/lib/gpu-agent-worker

ENV PATH="/opt/gpu-agent-mcp/.venv/bin:/usr/local/bin:/usr/bin:/bin"
USER gpuapi
EXPOSE 18090
CMD ["gpu-agent-api"]
