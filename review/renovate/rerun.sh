#!/usr/bin/env bash
set -euo pipefail
trap 'chmod -R a+rwX /work 2>/dev/null || true' EXIT
git config --global --add safe.directory '*'
export LOG_LEVEL=warn LOG_FORMAT=json RENOVATE_BINARY_SOURCE=install RENOVATE_DIST=/rerun/node_modules/renovate/dist
version=$(renovate --version | tail -1)
if [ "$version" != "$(node -p 'require("/rerun/package.json").dependencies.renovate')" ]; then
  echo "{\"files\":{},\"skipped\":{},\"errors\":[{\"file\":null,\"error\":\"the image runs Renovate $version\"}]}" >/work/rerun.json
  exit 0
fi
for tag in base head; do
  (cd "/work/$tag" && RENOVATE_PLATFORM=local RENOVATE_DRY_RUN=extract RENOVATE_REQUIRE_CONFIG=ignored \
    RENOVATE_CONFIG_FILE="$CONFIG" RENOVATE_REPORT_TYPE=file RENOVATE_REPORT_PATH="/work/extract-$tag.json" \
    RENOVATE_BASE_DIR=/work/renovate renovate >"/work/extract-$tag.log")
done
node /rerun/rerun.mjs /work/base /work/head "$CONFIG" /work/extract-base.json /work/extract-head.json /work/rerun.json /work/scratch
