# Dockerfile - Containerises a Python Flask application
#
# Author: Sebastián Rivera Valencia

FROM python:3.12-slim

# Install curl for healthcheck capability
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Set working directory inside the container
WORKDIR /app

# Copy dependency manifest first (better layer caching)
COPY requirements.txt .

# Install dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application code
COPY app.py .
COPY static/ ./static/

# Ensure the application binds to all interfaces
# (required for Docker port mapping to expose the service to the host)
RUN sed -i "s/127\.0\.0\.1/0.0.0.0/g" app.py

# Expose the application port
EXPOSE 5050

# Run the application
CMD ["python", "app.py"]
