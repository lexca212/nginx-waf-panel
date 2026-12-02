FROM php:8.3-cli-alpine

WORKDIR /app
RUN apk add --no-cache docker-cli

COPY index.php /app/index.php

EXPOSE 80
CMD ["php", "-S", "0.0.0.0:80", "-t", "/app"]
