FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive
# openssh-client = make real SSH sessions; sshpass = non-interactive passwords;
# iproute2 = add the per-session source-IP aliases (needs cap_add NET_ADMIN)
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client sshpass iproute2 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY simulate.py /opt/simulate.py
COPY bruteforce.py /opt/bruteforce.py
ENTRYPOINT ["python", "-u", "/opt/simulate.py"]
