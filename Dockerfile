FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MODE=hardened

WORKDIR /app

RUN groupadd --system dojo && useradd --system --gid dojo --create-home dojo

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN chown -R dojo:dojo /app

USER dojo

EXPOSE 8000

CMD ["waitress-serve", "--host=0.0.0.0", "--port=8000", "app.app:app"]
