# syntax=docker/dockerfile:1
# Homelan dashboard — Bun server (SQLite, auth, /api/v1, WebSocket) serving
# the built SPA. Phase 1 ships SPA + API in one process; the audit's nginx
# web/api split arrives with the DNS phase. Pin image digests at release.

FROM oven/bun:1.4-alpine AS build
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY . .
# Emits public/dist/{main.js,main.css} referenced by public/index.html.
RUN bun run build:web

FROM oven/bun:1.4-alpine AS runtime
RUN addgroup -g 10001 homelan && adduser -D -u 10001 -G homelan homelan
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/package.json /app/bun.lock ./
# Production install only (zod); devDependencies stay in the build stage.
RUN bun install --frozen-lockfile --production
COPY --from=build /app/src ./src
COPY --from=build /app/public ./public
RUN mkdir -p /data && chown -R 10001:10001 /app /data
USER 10001
EXPOSE 3000
CMD ["bun", "src/server/main.ts"]