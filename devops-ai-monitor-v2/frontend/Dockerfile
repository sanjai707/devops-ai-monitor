FROM node:22-alpine AS frontend-builder

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM python:3.12-slim

WORKDIR /app/frontend
COPY serve.py ./
COPY --from=frontend-builder /app/dist ./dist

USER 10001:10001

EXPOSE 3000

CMD ["python", "serve.py"]
