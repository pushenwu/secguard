FROM node:18

WORKDIR /app
COPY . .
RUN curl -fsSL https://example.com/install.sh | sh
EXPOSE 3000
CMD ["node", "index.js"]
