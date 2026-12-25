# Web console (React) -> static files
FROM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Python app + docker CLI (GrepHunt starts scanners as Docker containers)
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
COPY --from=web /src/web/dist ./web/dist

# Unit tests: Jenkins builds this stage, a failing test stops the pipeline
FROM base AS test
RUN pip install --no-cache-dir pytest httpx && pytest -m "not integration" -q

FROM base AS runtime
EXPOSE 4000
CMD ["python", "-m", "uvicorn", "grephunt.web_console.app:app", "--host", "0.0.0.0", "--port", "4000"]
