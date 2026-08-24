# SenseReady web console (Next.js) — client assessment platform.
# Uses Node 22 for the experimental node:sqlite store.
FROM node:22-slim AS build
WORKDIR /app

# Install dependencies (dev deps required to build Next/Tailwind/TS).
COPY package.json package-lock.json ./
COPY apps/web/package.json apps/web/package.json
COPY apps/mcp/package.json apps/mcp/package.json
COPY packages/schema/package.json packages/schema/package.json
COPY packages/controls/package.json packages/controls/package.json
COPY packages/sensors/package.json packages/sensors/package.json
COPY packages/store/package.json packages/store/package.json
COPY packages/riskready/package.json packages/riskready/package.json
COPY packages/engine/package.json packages/engine/package.json
RUN npm install

# Build the web app.
COPY . .
RUN NODE_OPTIONS=--experimental-sqlite npm run build -w @senseready/web

FROM node:22-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
# Persist the SQLite store outside the image.
ENV SENSEREADY_DATA_DIR=/data
RUN mkdir -p /data && chown -R node:node /data
COPY --from=build /app ./
USER node
EXPOSE 43123
# SENSEREADY_API_KEY should be provided at runtime to enforce authentication.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:43123/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["npm", "run", "start", "-w", "@senseready/web"]
