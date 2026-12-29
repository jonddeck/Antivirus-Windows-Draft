# MiniAV Docker container (Linux container)
# Build:  docker build -t miniav .
# Run scan:  docker run --rm miniav
# Run with args: docker run --rm miniav --scan-dir /data
# Store abuse.ch key: docker run --rm miniav --install-key <key>

FROM python:3.12-slim

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the scanner
COPY MiniAV.py /app/MiniAV.py

# Directories for data/reports and optional abuse.ch key
ENV MINIAV_DIR="/opt/miniav"
ENV MINIAV_DATA="/opt/miniav/data"

# Default: run a scan. Override with any MiniAV.py arguments.
ENTRYPOINT ["python3", "/app/MiniAV.py"]
CMD []