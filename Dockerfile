FROM node:22-bookworm

# Full (non-slim) image: ships python3/make/g++, so better-sqlite3 either grabs
# its prebuilt binding or compiles without extra apt layers.
#
# Also ships the isolated session browser (BitM) stack: chromium runs under Xvfb
# with x11vnc, and noVNC + a websockify-free ws<->rfb pipe (in serve.cjs) let the
# operator view/control it. `fonts-liberation` avoids tofu on sign-in pages.
RUN apt-get update && apt-get install -y --no-install-recommends \
      chromium xvfb x11vnc novnc fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json package-lock.json ./
RUN ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm ci --omit=dev --no-audit --no-fund

COPY . .

ENV NODE_ENV=production \
    SABLE_HOME=/data \
    SABLE_ADMIN_BIND=0.0.0.0

EXPOSE 80 443 8443 8787
CMD ["node", "scripts/serve.cjs"]
