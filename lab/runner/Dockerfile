FROM python:3.12-slim

WORKDIR /app
COPY runner.py .

# The docker socket is mounted at runtime by docker-compose.yml (VULN A05).
CMD ["sleep", "infinity"]
