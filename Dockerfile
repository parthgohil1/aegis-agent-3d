FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent ./agent
COPY web ./web
COPY server.py .
COPY reports ./reports

EXPOSE 8003
CMD ["python", "server.py"]
