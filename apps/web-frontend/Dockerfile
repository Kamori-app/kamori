# syntax=docker/dockerfile:1.7
FROM oven/bun:1.4.5-alpine AS dependencies

WORKDIR /workspace
COPY package.json bun.lock ./
COPY apps/admin-frontend/package.json apps/admin-frontend/package.json
COPY apps/cloud-server/package.json apps/cloud-server/package.json
COPY apps/kamori-desktop/package.json apps/kamori-desktop/package.json
COPY apps/kamori-mobile/package.json apps/kamori-mobile/package.json
COPY apps/web-frontend/package.json apps/web-frontend/package.json
COPY packages/crypto-core-lib/package.json packages/crypto-core-lib/package.json
COPY tests/acceptance/package.json tests/acceptance/package.json
RUN bun install --frozen-lockfile

FROM dependencies AS runtime-dependencies
RUN rm -rf node_modules apps/*/node_modules packages/*/node_modules tests/*/node_modules \
    && bun install --frozen-lockfile --production

FROM dependencies AS builder
COPY . .
ARG VITE_KAMORI_API_BASE_URL=https://api.kamori.oddbench.org
ARG VITE_KAMORI_WEB_APP_URL=https://app.kamori.oddbench.org/app
ENV VITE_KAMORI_API_BASE_URL=$VITE_KAMORI_API_BASE_URL
ENV VITE_KAMORI_WEB_APP_URL=$VITE_KAMORI_WEB_APP_URL
RUN bun run --filter web-frontend build
# The server sends the scripts' policies only from this file: an image without it
# would serve the engine and service workers with none.
RUN test -s apps/web-frontend/build/worker-csp.json

FROM node:26-alpine AS runtime
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 ORIGIN=https://app.kamori.oddbench.org
WORKDIR /workspace/apps/web-frontend
COPY --from=runtime-dependencies /workspace/node_modules /workspace/node_modules
COPY --from=runtime-dependencies /workspace/apps/web-frontend/node_modules ./node_modules
COPY --from=builder /workspace/apps/web-frontend/build ./build
COPY scripts/frontend-server.mjs ./server.mjs
USER 1000:1000
EXPOSE 3000
CMD ["node", "server.mjs"]
