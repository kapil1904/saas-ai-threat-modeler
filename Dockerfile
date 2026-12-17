# AI Threat Modeler: hacker-mode web UI in a container.
#   docker build -t ai-threat-modeler .
#   docker run --rm -p 8000:8000 ai-threat-modeler
# Then open http://localhost:8000. To use Ollama running on your machine:
#   docker run --rm -p 8000:8000 -e OLLAMA_URL=http://host.docker.internal:11434 ai-threat-modeler
FROM python:3.12-slim

RUN pip install --no-cache-dir "uv>=0.5"
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY testbed ./testbed
COPY knowledge ./knowledge
COPY schemas ./schemas
COPY examples ./examples
RUN uv sync --frozen --no-dev \
    && useradd --create-home --uid 10001 hacker \
    && mkdir -p /app/data && chown -R hacker /app/data /app/testbed/local_chatbot

USER hacker
EXPOSE 8000
# --share binds 0.0.0.0 inside the container; Docker's -p decides who can reach it.
CMD ["uv", "run", "--no-sync", "saas-ai-tm", "ui", "--hacker", "--share", "--no-open", "--port", "8000"]
