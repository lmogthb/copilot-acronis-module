FROM python:3.11-slim-bullseye

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /opt/copilot/app
COPY requirements.txt ./
RUN /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

COPY module.py utils.py ./
COPY routes ./routes
COPY schema ./schema
COPY services ./services

EXPOSE 80
CMD ["/opt/venv/bin/python", "module.py"]
