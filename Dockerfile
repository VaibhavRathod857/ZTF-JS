# Multi-target build for the ZTF-JS reference deployment.
#   docker build --target pds -t ztf-pds .   |  --target demo  |  --target dashboard
FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.base.json tsconfig.json ./
COPY packages ./packages
COPY examples ./examples
RUN npm ci
RUN npx tsc -b && npm run build -w ztf-dashboard
RUN npm prune --omit=dev

FROM node:22-slim AS pds
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app /app
# Named volumes inherit this ownership, so the unprivileged user can seed/write the policy file.
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 4000
CMD ["node", "packages/ztf-policy-service/dist/bin.js"]

FROM node:22-slim AS demo
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app /app
USER node
EXPOSE 3000
CMD ["node", "examples/express-demo/dist/server.js"]

FROM nginx:1.27-alpine AS dashboard
COPY packages/ztf-dashboard/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/packages/ztf-dashboard/dist /usr/share/nginx/html
EXPOSE 80
