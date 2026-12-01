FROM python:3.12-slim

WORKDIR /app
COPY metadata/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common/labconfig.py metadata/metadata.py ./

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", \
     "--access-logfile", "-", "metadata:app"]
