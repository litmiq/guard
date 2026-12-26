FROM node:24-alpine
LABEL org.opencontainers.image.source="https://github.com/litmiq/guard" org.opencontainers.image.licenses="Apache-2.0" org.opencontainers.image.description="Litmiq Guard: an MCP runtime firewall"
COPY dist/cli.js /app/litmiq-guard.mjs
COPY LICENSE NOTICE /app/
RUN mkdir -p /data && chown node:node /data
ENV LITMIQ_GUARD_HOME=/data
USER node
VOLUME /data
EXPOSE 8787
ENTRYPOINT ["node", "/app/litmiq-guard.mjs"]
CMD ["--help"]
