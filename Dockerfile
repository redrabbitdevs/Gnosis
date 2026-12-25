FROM node:24-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# the server runs no code from npm. It only reads the list of domain endings
FROM node:24-slim
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 GNOSIS_DATA=/data
COPY package.json ./
COPY src/core src/core
COPY src/server src/server
COPY --from=build /app/dist dist
COPY --from=build /app/node_modules/tlds/index.json /app/node_modules/tlds/package.json node_modules/tlds/
RUN mkdir -m 700 /data && chown node:node /data
USER node
VOLUME /data
EXPOSE 8080
CMD ["node", "src/server/index.ts"]
