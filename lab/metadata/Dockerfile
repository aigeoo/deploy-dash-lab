FROM python:3.12-slim

WORKDIR /app
COPY metadata.py requirements.txt ./

RUN pip install --no-cache-dir -r requirements.txt

CMD ["python3", "metadata.py"]
