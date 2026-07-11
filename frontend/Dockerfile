# AEGIS frontend — Vite build served by nginx.
# VITE_API_BASE is baked at build time (the browser calls the backend directly),
# so pass it as a build arg matching your public backend URL.
FROM node:20-alpine AS build

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

COPY . .

ARG VITE_API_BASE=http://localhost:8002
ENV VITE_API_BASE=$VITE_API_BASE
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=4s --retries=5 \
    CMD wget -qO- http://localhost/ >/dev/null 2>&1 || exit 1
