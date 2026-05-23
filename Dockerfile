FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client \
        sshpass \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir cryptography pyperclip

WORKDIR /app
COPY pm .

ENTRYPOINT ["python3", "/app/pm"]
