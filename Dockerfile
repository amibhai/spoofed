FROM python:3.11-slim

LABEL maintainer="spoof-toolkit" \
      description="Async network spoofing suite for authorized security testing" \
      version="2.0.0"

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev \
        iproute2 \
        iptables \
        aircrack-ng \
        wireless-tools \
        iw \
        net-tools \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/spoof-toolkit

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TERM=xterm-256color

# Tests run without root inside container
RUN useradd -m tester && chown -R tester:tester /opt/spoof-toolkit
USER tester
RUN pip install --no-cache-dir --user pytest pytest-asyncio pytest-cov

USER root

ENTRYPOINT ["python3", "spoof_toolkit.py"]
CMD ["--help"]
