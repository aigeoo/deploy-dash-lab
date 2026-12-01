FROM python:3.12-slim

WORKDIR /app
COPY dashboard/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common/labconfig.py dashboard/app.py ./
COPY seed/ /srv/seed/

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--preload", \
     "--access-logfile", "-", "app:app"]
