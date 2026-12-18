FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin module

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /opt/copilot/app
COPY requirements.txt ./
RUN /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

COPY module.py utils.py ./
COPY routes ./routes
COPY schema ./schema
COPY services ./services

# The module writes debug.log where it starts: a directory of its own, the only one it can write.
RUN mkdir /opt/copilot/logs && chown module:module /opt/copilot/logs
WORKDIR /opt/copilot/logs
USER module

# Docker lets a non-root process bind port 80 inside a container (ip_unprivileged_port_start=0).
EXPOSE 80
CMD ["/opt/venv/bin/python", "/opt/copilot/app/module.py"]
