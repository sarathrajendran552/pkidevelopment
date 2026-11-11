FROM node:24-trixie-slim AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY index.html vite.config.js ./
COPY src ./src

# Override at build time if jsonsigner runs elsewhere. The browser must be able
# to reach this URL directly, so 127.0.0.1 means the client machine.
ARG VITE_JSONSIGNER_URL=http://127.0.0.1:5050
ENV VITE_JSONSIGNER_URL=$VITE_JSONSIGNER_URL

RUN npm run build


FROM node:24-trixie-slim AS runtime

WORKDIR /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=7070

COPY --from=build /app/dist ./dist
COPY server ./server

USER node

EXPOSE 7070

CMD ["node", "server/server.mjs"]
