# Research PoC only (see shields/README.md
# § 6) — proves whether uopz_set_hook/uopz_set_return can do for PHP
# what Byte Buddy's Advice does for the JVM shim in ../jvm.
# PHP isn't installed on the host this was built on, so this runs the
# proof inside a container instead of assuming it would work.
FROM php:8.3-cli-bookworm

# The official php image builds PHP from source and already ships
# phpize/php-config for exactly this — no distro -dev package needed,
# just a compiler (build-essential already present in -bookworm's base
# build stage, kept explicit here for clarity/robustness).
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends build-essential \
    && pecl install uopz-7.1.1 \
    && docker-php-ext-enable uopz \
    # uopz's own docs recommend disabling opcache's optimizer when uopz is loaded.
    && echo "opcache.optimization_level=0" >> /usr/local/etc/php/conf.d/uopz-settings.ini \
    && rm -rf /var/lib/apt/lists/* /tmp/pear

WORKDIR /app
COPY src/ /app/
