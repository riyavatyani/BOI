FROM node:18-alpine

# Install Python and essential compilation tools needed for script execution
RUN apk add --no-cache python3 make g++ gcc

WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 5000
CMD ["npm", "start"]