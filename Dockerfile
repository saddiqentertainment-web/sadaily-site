FROM node:24-alpine
WORKDIR /app
COPY server.mjs Sadaily_Site.html ./
CMD ["node","server.mjs"]
