FROM node:22.18-bookworm-slim

WORKDIR /app
ENV NODE_ENV=production

COPY package.json ./
RUN npm install --include=dev --no-audit --no-fund

COPY . .
RUN npm run build

EXPOSE 10000
CMD ["npm", "run", "dev"]
