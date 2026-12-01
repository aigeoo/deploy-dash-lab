FROM python:3.12-slim

WORKDIR /app
COPY mirror/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY common/labconfig.py mirror/mirror.py ./
COPY seed/ /srv/seed/

CMD ["gunicorn", "--bind", "0.0.0.0:8081", "--workers", "2", "--preload", \
     "--access-logfile", "-", "mirror:app"]
