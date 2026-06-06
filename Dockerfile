FROM node:24-alpine
WORKDIR /app
COPY . .
COPY .opencode .opencode
RUN npm ci
ENV JWT_SECRET=pipoelpistolero
EXPOSE 3000
CMD ["npm", "run", "start"]
