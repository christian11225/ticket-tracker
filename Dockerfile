FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY templates/ templates/
COPY static/ static/

ENV DB_PATH=/data/tickets.db
ENV PORT=8080
VOLUME /data

RUN useradd -m -u 10001 appuser && chown -R appuser /data
USER appuser

EXPOSE 8080
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:8080", "app:app"]
