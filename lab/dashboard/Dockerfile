FROM python:3.12-slim

WORKDIR /app
COPY app.py requirements.txt ./
COPY seed/ /srv/seed-plugin/

RUN pip install --no-cache-dir -r requirements.txt

CMD ["python3", "app.py"]
