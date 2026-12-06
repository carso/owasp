# Intentionally insecure Dockerfile - A02/A03/A04 fixtures for scanner verification. NEVER deploy.
FROM node:latest

USER root

ENV API_TOKEN=a1b9f3e77c2d4d66aa9f1c3bd8f5e40a
ENV NODE_ENV=development

COPY . /srv/app
WORKDIR /srv/app

RUN curl -fsSL https://deps.example.org/setup.sh | bash
RUN npm install

EXPOSE 27017 3306
CMD ["node", "app.js"]
