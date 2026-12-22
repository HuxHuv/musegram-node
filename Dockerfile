# node server
FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY index.js schema.sql ./
COPY lib ./lib
COPY scripts ./scripts
ENV NODE_ENV=production \
    PORT=27135 \
    DATA_DIR=/data \
    DB_FILE=/data/gram-multi.db
VOLUME ["/data"]
EXPOSE 27135
CMD ["node", "index.js"]
