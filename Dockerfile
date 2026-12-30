# ETA-Forensics Production Container (Node.js Express + Python Forensic Engine)
FROM node:22-bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NODE_ENV=production \
    PORT=8080

# Install Python 3 + pip + build essentials for native Python packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python forensic engine dependencies
COPY requirements.txt ./
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

# Install Node.js / React / Express dependencies
COPY package.json package-lock.json* ./
RUN npm install --legacy-peer-deps

# Copy full application source
COPY . .

# Build React production bundle into dist/
RUN npm run build

# Ensure runtime storage directories exist
RUN mkdir -p data/uploads data/reports data/processed data/synthetic

EXPOSE 8080

CMD ["node", "node_modules/tsx/dist/cli.mjs", "server.ts"]
