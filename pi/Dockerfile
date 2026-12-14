FROM python:3.12-slim
RUN pip install --no-cache-dir flask gunicorn
WORKDIR /app
COPY app.py .
USER nobody
CMD ["gunicorn","-w","1","--threads","4","-b","127.0.0.1:8090","-b","0.0.0.0:8091","app:app"]
