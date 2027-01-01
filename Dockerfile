FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && apt-get clean && openssl cms -help >/dev/null 2>&1
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --cache=/tmp/npm --omit=dev --ignore-scripts --no-audit --no-fund && rm -rf /tmp/npm && mkdir /data /app/ipc && chown node:node /data /app/ipc
COPY src/ ./src/
COPY assets/ ./assets/
COPY scripts/reconcile.js ./scripts/reconcile.js
RUN ln -s scripts/reconcile.js reconcile.js
ENV NODE_ENV=production
USER node
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["node","-e","fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node","src/server.js"]
