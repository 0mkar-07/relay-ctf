FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system relay && useradd --system --gid relay --no-create-home relay

WORKDIR /app
COPY config.py generators.py strings.py server.py ./

USER relay
EXPOSE 1337

CMD ["python", "-u", "server.py"]
