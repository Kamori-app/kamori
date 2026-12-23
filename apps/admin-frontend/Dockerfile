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
ENV VITE_KAMORI_API_BASE_URL=$VITE_KAMORI_API_BASE_URL
RUN bun run --filter admin-frontend build

FROM node:24-alpine AS runtime
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 ORIGIN=https://admin.kamori.oddbench.org
WORKDIR /workspace/apps/admin-frontend
COPY --from=runtime-dependencies /workspace/node_modules /workspace/node_modules
COPY --from=runtime-dependencies /workspace/apps/admin-frontend/node_modules ./node_modules
COPY --from=builder /workspace/apps/admin-frontend/build ./build
COPY scripts/frontend-server.mjs ./server.mjs
USER 1000:1000
EXPOSE 3000
CMD ["node", "server.mjs"]
