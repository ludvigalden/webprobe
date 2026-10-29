#!/usr/bin/env bash
# Generated check-script manifest — data only, sourced by the
# entrypoints in this directory. The configuration sync owns these
# bytes; editing them trips the freshness stamp and the sync drift
# report. All tables are derived from the authored configuration
# files at sync time; the shell never parses them.
# shellcheck disable=SC2034
CISCRIPTS_VERSION='1'
# shellcheck disable=SC2034
CI_BASE_DEFAULT=''
# shellcheck disable=SC2034
CI_RANGE_SCAN='0'
# shellcheck disable=SC2034
CI_AUTHOR_COUNT='0'
# shellcheck disable=SC2034
CI_STAGE_COUNT='0'
# shellcheck disable=SC2034
CI_TOOL_COUNT='2'
# shellcheck disable=SC2034
CI_TOOL_1_NAME='webprobe-chromium'
# shellcheck disable=SC2034
CI_TOOL_1_TIER='lazy'
# shellcheck disable=SC2034
CI_TOOL_1_SCOPE='system'
# shellcheck disable=SC2034
CI_TOOL_1_DIR=''
# shellcheck disable=SC2034
CI_TOOL_1_VERSION_CMD=$'webprobe-chromium\x1f--version'
# shellcheck disable=SC2034
CI_TOOL_1_VERSION_REGEX='[0-9]+(\.[0-9]+)*(-[0-9A-Za-z.]+)?'
# shellcheck disable=SC2034
CI_TOOL_1_MIN_VERSION=''
# shellcheck disable=SC2034,SC2016
CI_TOOL_1_INSTALL_LINUX='command -v webprobe >/dev/null || { echo "webprobe-chromium: webprobe is not on PATH; install webprobe first" >&2; exit 1; }; [ -n "${RUNPACK_ARTIFACT:-}" ] || { echo "webprobe-chromium: no verified artifact was handed to the install step" >&2; exit 1; }; webprobe browsers install --version 156.0.8078.73 --artifact "$RUNPACK_ARTIFACT"'
# shellcheck disable=SC2034,SC2016
CI_TOOL_1_INSTALL_DARWIN='command -v webprobe >/dev/null || { echo "webprobe-chromium: webprobe is not on PATH; install webprobe first" >&2; exit 1; }; [ -n "${RUNPACK_ARTIFACT:-}" ] || { echo "webprobe-chromium: no verified artifact was handed to the install step" >&2; exit 1; }; webprobe browsers install --version 156.0.8078.73 --artifact "$RUNPACK_ARTIFACT"'
# shellcheck disable=SC2034
CI_TOOL_1_USEDBY=''
# shellcheck disable=SC2034
CI_TOOL_2_NAME='webprobe-lightpanda'
# shellcheck disable=SC2034
CI_TOOL_2_TIER='lazy'
# shellcheck disable=SC2034
CI_TOOL_2_SCOPE='system'
# shellcheck disable=SC2034
CI_TOOL_2_DIR=''
# shellcheck disable=SC2034
CI_TOOL_2_VERSION_CMD=$'webprobe-lightpanda\x1f--version'
# shellcheck disable=SC2034
CI_TOOL_2_VERSION_REGEX='[0-9]+(\.[0-9]+)*(-[0-9A-Za-z.]+)?'
# shellcheck disable=SC2034
CI_TOOL_2_MIN_VERSION=''
# shellcheck disable=SC2034,SC2016
CI_TOOL_2_INSTALL_LINUX='command -v webprobe >/dev/null || { echo "webprobe-lightpanda: webprobe is not on PATH; install webprobe first" >&2; exit 1; }; [ -n "${RUNPACK_ARTIFACT:-}" ] || { echo "webprobe-lightpanda: no verified artifact was handed to the install step" >&2; exit 1; }; webprobe browsers install --lightpanda --version 1.0.2 --artifact "$RUNPACK_ARTIFACT"'
# shellcheck disable=SC2034,SC2016
CI_TOOL_2_INSTALL_DARWIN='command -v webprobe >/dev/null || { echo "webprobe-lightpanda: webprobe is not on PATH; install webprobe first" >&2; exit 1; }; [ -n "${RUNPACK_ARTIFACT:-}" ] || { echo "webprobe-lightpanda: no verified artifact was handed to the install step" >&2; exit 1; }; webprobe browsers install --lightpanda --version 1.0.2 --artifact "$RUNPACK_ARTIFACT"'
# shellcheck disable=SC2034
CI_TOOL_2_USEDBY=''
# shellcheck disable=SC2034
CI_BOOTSTRAP_COUNT='0'
