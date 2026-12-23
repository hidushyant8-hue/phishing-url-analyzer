# Stage 1: Build React + Vite frontend
FROM node:20-alpine AS frontend-build

WORKDIR /frontend

COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install

COPY frontend/ ./
RUN npm run build

# Stage 2: FastAPI backend + pre-trained ML model + static frontend bundle
FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SQLITE_DB_PATH=/tmp/phishguard.db \
    MODEL_PATH=/app/ml/model.joblib \
    CACHE_TTL_SECONDS=900 \
    CORS_ORIGINS=*

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ .

# Ensure model.joblib is present and trained with the container's scikit-learn version
RUN python ml/train_model.py

# Copy built frontend static assets into /app/static
COPY --from=frontend-build /frontend/dist /app/static

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
