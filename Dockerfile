FROM python:3.12-slim

WORKDIR /app

# Install system dependencies (dig for DNS block lookups)
RUN apt-get update && apt-get install -y --no-install-recommends dnsutils curl && rm -rf /var/lib/apt/lists/*

# Install the hash-pinned Python dependencies, then remove the installers
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt \
    && pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.12/ensurepip

# Copy application code
COPY app.py config.py database.py auth.py rate_limiter.py security.py ./
COPY routes/ routes/
COPY services/ services/
COPY clients/ clients/
COPY templates/ templates/
COPY static/ static/
COPY scripts/ scripts/
COPY opencanary/ opencanary/

# Unprivileged runtime user; /data is the persistent volume
RUN useradd --create-home --shell /usr/sbin/nologin app \
    && mkdir -p /data /app/offline_bundle \
    && chown app:app /data /app/offline_bundle

ENV DATABASE_PATH="/data/soc_ip_blocker.db"
ENV PYTHONUNBUFFERED=1

EXPOSE 5000

# Starts as root only to take ownership of volumes created by older images
CMD ["sh", "-c", "chown -R app:app /data && exec setpriv --reuid=app --regid=app --init-groups env HOME=/home/app gunicorn --bind 0.0.0.0:5000 --workers 1 --threads 4 'app:create_app()'"]
