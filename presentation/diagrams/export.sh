#!/bin/sh
# Export every .drawio here to PNG (for the slides) and SVG, with the
# draw.io desktop application run headless in a container.
cd "$(dirname "$0")" || exit 1
for format in png svg; do
    docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/data rlespinasse/drawio-export \
        --format "$format" --scale 3 --border 4 --output . --remove-page-suffix || exit 1
done
