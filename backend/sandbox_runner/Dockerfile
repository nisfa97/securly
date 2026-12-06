FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin sandboxuser \
    && pip install --no-cache-dir fastapi==0.115.6 uvicorn==0.32.1 pydantic==2.10.3

WORKDIR /app
COPY runner.py /app/runner.py

USER sandboxuser
EXPOSE 9000

CMD ["uvicorn", "runner:app", "--host", "0.0.0.0", "--port", "9000"]
