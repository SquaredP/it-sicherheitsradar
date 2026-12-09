#!/bin/sh
# Setzt die Versionsnummer an app.css/app.js in index.html (Cache-Busting).
# Aufruf: sh scripts/bump.sh 1.0.2
set -e
V="$1"; [ -n "$V" ] || { echo "Version angeben"; exit 1; }
sed -i -E "s/app\.(css|js)\?v=[0-9.]+/app.\1?v=$V/g" index.html
grep -o 'app\.[a-z]*?v=[0-9.]*' index.html
