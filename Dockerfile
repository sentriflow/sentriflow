# syntax=docker/dockerfile:1

# Build stage: same commands as .github/workflows/release-cli.yml
FROM oven/bun:1 AS build
WORKDIR /src
COPY . .
RUN bun install --frozen-lockfile --filter @sentriflow/cli --filter @sentriflow/reports
RUN cd packages/cli && bun run build
RUN bun build packages/cli/dist/index.js --compile --outfile /sentriflow

# Runtime stage
FROM debian:bookworm-slim
RUN useradd --create-home --uid 10001 sentriflow \
 && mkdir /work && chown sentriflow /work
COPY --from=build /sentriflow /usr/local/bin/sentriflow
USER sentriflow
WORKDIR /work
# ADR 0008: /work is usually the scanned tree, so no config is auto-loaded.
# An explicit `--config <path>` on the command line overrides --no-config.
ENTRYPOINT ["sentriflow", "--no-config"]
CMD ["--help"]
