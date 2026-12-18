#!/bin/sh
set -e
php-fpm -D
exec nginx -c /etc/nginx/nginx.conf
