FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html 404.html favicon.svg /usr/share/nginx/html/
COPY assets /usr/share/nginx/html/assets
COPY docs /usr/share/nginx/html/docs

EXPOSE 80
