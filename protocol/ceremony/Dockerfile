# Coordination server of the phase-2 ceremony (see README.md).
#   docker compose up -d --build
FROM node:24-bookworm-slim

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY server.mjs coordinator.mjs ./
COPY lib ./lib
COPY dist ./dist

ENV CEREMONY_DIR=/data PORT=8787
RUN mkdir /data && chown node:node /data
VOLUME /data
USER node
EXPOSE 8787
CMD ["node", "server.mjs"]
