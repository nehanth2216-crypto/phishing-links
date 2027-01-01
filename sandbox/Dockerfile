FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install --with-deps chromium \
    && groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --shell /usr/sbin/nologin sandbox \
    && chmod -R a+rX /ms-playwright

COPY . /app/sandbox

USER 10001:10001
EXPOSE 8090

CMD ["uvicorn", "sandbox.app:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]
