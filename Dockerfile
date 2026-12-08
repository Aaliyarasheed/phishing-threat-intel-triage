FROM python:3.12-slim

RUN useradd --create-home --shell /usr/sbin/nologin socanalyst
WORKDIR /app

COPY src/ ./src/
COPY samples/ ./samples/

USER socanalyst
EXPOSE 8090

CMD ["python", "src/web_dashboard.py"]
