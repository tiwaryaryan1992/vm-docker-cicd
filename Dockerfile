# ---- Static landing page, served by Nginx ----
FROM nginx:1.27-alpine

# Replace the default site with ours
COPY site/ /usr/share/nginx/html/

EXPOSE 80
# nginx base image already runs: nginx -g 'daemon off;'
