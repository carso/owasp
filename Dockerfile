# OWASP Top 10 (2025) scanner - headless CLI image.
# Stage 1 bundles src/cli.ts (zero runtime deps: engine + exporters are pure Node)
# into a single CommonJS file; stage 2 runs it on a clean node:20-slim with no
# node_modules at all.
#
# Build:  docker build -t owasp-top10-scanner:local .
# Run:    docker run --rm -v <repo>:/scan owasp-top10-scanner
# Reports: docker run --rm -v <repo>:/scan:ro -v <outdir>:/reports owasp-top10-scanner --out /reports

# syntax=docker/dockerfile:1

FROM node:20-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --omit=optional
COPY tsconfig.json ./
COPY electron/ipc/exporter.ts ./electron/ipc/
COPY src ./src
RUN npx esbuild src/cli.ts --bundle --platform=node --format=cjs --target=node20 --outfile=dist-cli/cli.js

FROM node:20-slim
LABEL org.opencontainers.image.title="owasp-top10-scanner" \
      org.opencontainers.image.description="OWASP Top 10 (2025) static security scanner (headless CLI)"
COPY --from=build /src/dist-cli/cli.js /app/cli.js
# stdin is not a TTY under `docker run`, so Node streams stderr unbuffered and
# scan progress shows up live in CI logs.
ENV NODE_OPTIONS=--no-warnings
WORKDIR /work
ENTRYPOINT ["node", "/app/cli.js"]
CMD ["/scan"]
