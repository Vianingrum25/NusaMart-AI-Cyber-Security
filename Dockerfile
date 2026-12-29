FROM ubuntu:24.04
RUN apt-get update && apt-get install -y python3 python3-pip suricata
WORKDIR /app
COPY requirements.txt .
RUN pip install --break-system-packages -r requirements.txt && playwright install --with-deps chromium
COPY . .
CMD ["bash", "tests/reproduce.sh"]
