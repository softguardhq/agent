# Real PHP-FPM + nginx verification stack — answers the one item left
# unverified in ../README.md: does the shim actually work under FPM's
# per-worker-reuse model, loaded the real way (auto_prepend_file), not
# just under PHP CLI's explicit require/loop. Build context must be
# shields/php/ (the parent of this fpm/ dir), so this can COPY
# the shared ../src files: `docker build -f fpm/Dockerfile .` run from
# shields/php/.
FROM php:8.3-fpm-bookworm

# php:8.3-fpm-bookworm ships opcache ON by default (with JIT) under
# the FPM SAPI — `opcache.optimization_level=0` alone (the previous
# setting here) only disables the optimizer's constant-folding passes,
# it doesn't stop opcache from caching the function itself, which is
# uopz's documented conflict: opcache's cached function entry wins over
# uopz_set_return()'s override. Confirmed by direct repro: the same
# uopz_set_return() call intercepts correctly with opcache.enable=0
# and silently does nothing with it left on — this was invisible under
# PHP CLI (opcache.enable_cli defaults to Off, a separate directive),
# which is why it only ever showed up here, under real FPM.
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends build-essential nginx \
    && pecl install uopz-7.1.1 \
    && docker-php-ext-enable uopz \
    && echo "opcache.enable=0" >> /usr/local/etc/php/conf.d/uopz-settings.ini \
    && rm -rf /var/lib/apt/lists/* /tmp/pear

COPY fpm/zz-softguard.conf /usr/local/etc/php-fpm.d/zz-softguard.conf
COPY fpm/nginx.conf /etc/nginx/nginx.conf
COPY fpm/start.sh /start.sh
RUN chmod +x /start.sh

# The real deployment mechanism this verifies: auto_prepend_file runs
# shield-check.php at the top of every single request, automatically —
# no explicit require in the app code, no poll loop to build.
RUN echo "auto_prepend_file = /app/vendor/shield-check.php" > /usr/local/etc/php/conf.d/zz-softguard-prepend.ini

RUN mkdir -p /app/vendor
COPY fpm/app/index.php /app/index.php
COPY fpm/app/shield-check.php /app/vendor/shield-check.php
COPY src/ShieldAgent.php /app/vendor/ShieldAgent.php
COPY src/vulnerable/Gadget.php /app/vendor/Gadget.php

EXPOSE 8080
CMD ["/start.sh"]
