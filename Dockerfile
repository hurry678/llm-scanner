FROM python:3.11-slim

WORKDIR /app

COPY pyproject.toml .
COPY llm_scanner/ llm_scanner/

RUN pip install --no-cache-dir -e ".[web]"

EXPOSE 8000

CMD ["llm-scanner", "web", "--host", "0.0.0.0", "--port", "8000", "--no-browser"]
