FROM python:3.12-slim

# Install system dependencies for python-magic
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create uploads directory
RUN mkdir -p /data/uploads

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DB_PATH=/tmp/offertrust.db
ENV UPLOAD_DIR=/tmp/uploads
ENV PORT=8080

# Expose port
EXPOSE 8080

# Start the application
CMD uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}
