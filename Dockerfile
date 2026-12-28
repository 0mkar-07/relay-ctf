FROM gcc:13-bookworm AS radio-builder

WORKDIR /build
COPY radio.c ./
RUN gcc -O2 -Wall -Wextra -s -o /build/radio radio.c

FROM scratch AS handout
COPY --from=radio-builder /build/radio /radio

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system relay && useradd --system --gid relay --no-create-home relay

WORKDIR /app
COPY config.py generators.py strings.py server.py ./

USER relay
EXPOSE 1337

CMD ["python", "-u", "server.py"]
