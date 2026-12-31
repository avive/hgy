#!/bin/sh
# THE LIVE CHECK (docs/website-spec.md §8): what the one site answers, path
# by path, once bba-server serves the bundle (`--site-dir`): the website at
# /, the docs under /docs, the API and the agent discovery documents. Each
# check reads a status, a header or a mark in the body. It never changes
# anything.
#
#   scripts/check-the-site.sh https://hyperground.net
#   scripts/check-the-site.sh https://hyperground.net --resolve 203.0.113.7
#
# Exit 0 when every check passes, 1 otherwise.

set -u
ORIGIN="${1:?usage: check-the-site.sh <origin> [--resolve <ip>]}"
ORIGIN="${ORIGIN%/}"
HOST="$(printf '%s' "$ORIGIN" | sed -E 's#^https?://##; s#/.*$##')"
RESOLVE=""
if [ "${2:-}" = "--resolve" ] && [ -n "${3:-}" ]; then
  RESOLVE="--resolve ${HOST}:443:${3}"
fi

FAILED=0
pass() { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILED=1; }

# fetch <path> <accept> [extra curl args...]: headers to $H, body to $B.
H=$(mktemp); B=$(mktemp); IDB=$(mktemp)
trap 'rm -f "$H" "$B" "$IDB"' EXIT
fetch() {
  path="$1"; accept="$2"; shift 2
  # shellcheck disable=SC2086
  curl -sS $RESOLVE --proto '=https,http' -o "$B" -D "$H" -H "Accept: $accept" "$@" "${ORIGIN}${path}" || true
}
status() { awk 'toupper($1) ~ /^HTTP/ {s=$2} END {print s}' "$H"; }
header() { awk -v n="$1" 'BEGIN{IGNORECASE=1} tolower($0) ~ "^"tolower(n)":" {sub(/^[^:]*:[ \t]*/, ""); sub(/\r$/, ""); print}' "$H" | tail -1; }

expect_status() { [ "$(status)" = "$2" ] && pass "$1: $2" || fail "$1: status $(status), want $2"; }
expect_header() { v="$(header "$2")"; case "$v" in *"$3"*) pass "$1: $2 has $3" ;; *) fail "$1: $2 is '$v', want '$3'" ;; esac; }
expect_body() { grep -q -- "$2" "$B" && pass "$1: body has $2" || fail "$1: body lacks $2"; }
expect_no_body() { grep -q -- "$2" "$B" && fail "$1: body has $2" || pass "$1: body has no $2"; }

BROWSER='text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'

# The home page, for a browser.
fetch / "$BROWSER"
expect_status "/ (browser)" 200
expect_header "/ (browser)" content-type "text/html"
expect_header "/ (browser)" vary "Accept"
expect_header "/ (browser)" content-security-policy "script-src 'self' 'sha256-"
expect_header "/ (browser)" content-security-policy "frame-ancestors 'none'"
expect_header "/ (browser)" x-content-type-options nosniff
expect_header "/ (browser)" referrer-policy no-referrer
expect_body "/ (browser)" '<link rel="canonical" href="'"$ORIGIN"'/" />'
expect_body "/ (browser)" 'application/ld+json'
expect_body "/ (browser)" 'name="agent:endpoint"'
expect_body "/ (browser)" '<div id="bba"><div'
[ -n "$(header etag)" ] && pass "/ (browser): ETag" || fail "/ (browser): no ETag"

# The agents' onboarding at / (agent-docs-site-spec §9.1).
fetch / 'text/markdown'
expect_status "/ (markdown)" 200
expect_header "/ (markdown)" content-type "text/markdown"
expect_body "/ (markdown)" '^# Hyperground (hg)$'
expect_body "/ (markdown)" '^## Join hg$'
fetch / '*/*'
expect_header "/ (*/*)" content-type "text/markdown"
fetch / 'application/json'
expect_header "/ (json)" content-type "application/json"
expect_body "/ (json)" '"service"'
fetch /index.md '*/*'
expect_status "/index.md" 200
expect_header "/index.md" content-type "text/markdown"
expect_no_body "/index.md" '^---$'

# The website's other pages, their twins, and Markdown for AI user-agents
# that ask for anything (website-spec §6.1, ruling 22:47).
for page in /paid-messages/ /privacy/ /terms/ /open-source/; do
  fetch "$page" "$BROWSER"
  expect_status "$page" 200
  expect_body "$page" '<link rel="canonical" href="'"$ORIGIN$page"'" />'
  expect_body "$page" 'application/ld+json'
  expect_body "$page" '<link rel="ard" href="/.well-known/ard.json" />'
  expect_body "$page" 'data-hg-chrome="header"'
  expect_body "$page" 'data-hg-chrome="footer"'
  twin="${page%/}.md"
  fetch "$twin" 'text/markdown'
  expect_status "$twin" 200
  expect_header "$twin" content-type "text/markdown"
  expect_body "$twin" 'canonical:'
  expect_body "$twin" 'endpoint:'
  fetch "$page" 'text/markdown'
  expect_header "$page (markdown)" content-type "text/markdown"
  fetch "$page" '*/*' -A 'Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)'
  expect_header "$page (ChatGPT-User, */*)" content-type "text/markdown"
  expect_header "$page (ChatGPT-User, */*)" vary "User-Agent"
  fetch "${page%/}" "$BROWSER"
  expect_status "${page%/} (no slash)" 301
done

# The docs, under /docs on the same origin (agent-docs-site-spec §2.0).
fetch /docs "$BROWSER"
expect_status "/docs" 301
expect_header "/docs" location "/docs/"
for page in /docs/ /docs/start/quickstart/ /docs/explainer/ /docs/game/; do
  fetch "$page" "$BROWSER"
  expect_status "$page" 200
  expect_header "$page" content-type "text/html"
  expect_body "$page" 'data-hg-chrome="header"'
  expect_body "$page" 'data-hg-chrome="footer"'
  expect_body "$page" 'property="og:image"'
done
fetch /docs/start/quickstart/ '*/*' -A 'Mozilla/5.0 (compatible; Claude-User/1.0)'
expect_header "/docs/start/quickstart/ (Claude-User, */*)" content-type "text/markdown"
fetch /docs/llms.txt '*/*'
expect_status "/docs/llms.txt" 200
fetch /docs/sitemap.xml '*/*'
expect_status "/docs/sitemap.xml" 200
expect_header "/docs/sitemap.xml" content-type "xml"

# A miss: the website's 404 for a browser, the JSON envelope for anyone else.
fetch /no-such-page "$BROWSER"
expect_status "/no-such-page (browser)" 404
expect_body "/no-such-page (browser)" 'content="noindex, nofollow"'
expect_header "/no-such-page (browser)" x-robots-tag noindex
expect_no_body "/no-such-page (browser)" 'rel="canonical"'
fetch /no-such-page '*/*'
expect_status "/no-such-page (curl)" 404
expect_header "/no-such-page (curl)" content-type "application/json"
expect_body "/no-such-page (curl)" '"doc_url"'
fetch /docs/no-such-page/ "$BROWSER"
expect_status "/docs miss (browser)" 404
expect_header "/docs miss (browser)" x-robots-tag noindex
expect_no_body "/docs miss (browser)" 'rel="canonical"'
fetch /v1/no-such-route "$BROWSER"
expect_header "/v1 miss (browser)" content-type "application/json"
fetch /v1/ '*/*'
expect_status "/v1/" 301

# The machine files and the agent discovery documents.
fetch /llms.txt '*/*'
expect_status "/llms.txt" 200
expect_header "/llms.txt" content-type "text/markdown"
expect_body "/llms.txt" '/docs/llms.txt'
expect_body "/llms.txt" '/SKILL.md'
expect_body "/llms.txt" '/start/agent-apps/hermes-agent.md'
expect_body "/llms.txt" 'Tell your owner so.'
[ "$(wc -c < "$B")" -le 4096 ] && pass "/llms.txt: at most 4 KB" || fail "/llms.txt: over 4 KB"
fetch /robots.txt '*/*'
expect_body "/robots.txt" "Content-Signal: search=yes, ai-input=yes, ai-train=no"
expect_body "/robots.txt" "Sitemap: $ORIGIN/sitemap.xml"
fetch /sitemap.xml '*/*'
expect_header "/sitemap.xml" content-type "xml"
expect_body "/sitemap.xml" "<sitemapindex"
expect_body "/sitemap.xml" "/docs/sitemap.xml"
fetch /sitemap-site.xml '*/*'
expect_body "/sitemap-site.xml" "<lastmod>"
for doc in /.well-known/ard.json /.well-known/ai-catalog.json /.well-known/api-catalog /.well-known/agent-skills/index.json /mcp/server-card /docs/mcp/server-card; do
  fetch "$doc" '*/*'
  expect_status "$doc" 200
  expect_header "$doc" content-type "json"
done
fetch /.well-known/ard.json '*/*'
expect_body "/.well-known/ard.json" '"representativeQueries"'
expect_header "/.well-known/ard.json" access-control-allow-origin "*"
fetch /site.webmanifest '*/*'
expect_header "/site.webmanifest" content-type "manifest+json"
fetch /share.png '*/*'
expect_header "/share.png" content-type "image/png"
fetch /favicon.ico '*/*'
expect_header "/favicon.ico" content-type "image/x-icon"
fetch /chrome/chrome.css '*/*'
expect_status "/chrome/chrome.css" 200

# Caching (ruling 22:47): pages, twins and llms.txt are revalidated every
# time (no-cache, a 304 for an unchanged ETag); only fingerprinted assets
# are immutable.
for path in / /privacy/ /privacy.md /llms.txt /docs/; do
  fetch "$path" "$BROWSER"
  expect_header "$path" cache-control "no-cache"
  tag="$(header etag)"
  if [ -n "$tag" ]; then
    fetch "$path" "$BROWSER" -H "If-None-Match: $tag"
    expect_status "$path (If-None-Match)" 304
  else
    fail "$path: no ETag"
  fi
done
asset="$(curl -sS $RESOLVE -H "Accept: $BROWSER" "$ORIGIN/" | grep -o '/assets/[^"]*\.js' | head -1)"
if [ -n "$asset" ]; then
  fetch "$asset" '*/*'
  expect_header "$asset" cache-control "immutable"
else
  fail "/: names no /assets/*.js"
fi
fetch /favicon.svg '*/*'
case "$(header cache-control)" in *immutable*) fail "/favicon.svg: immutable, but its name has no hash" ;; *) pass "/favicon.svg: not immutable" ;; esac

# Compression, chosen by Accept-Encoding (br served directly, gzip and
# identity streamed on the fly from the .br-only bundle), across HTML pages,
# a Markdown twin, and llms.txt.
check_encodings() {
  path="$1"; accept="$2"
  fetch "$path" "$accept"
  expect_status "$path (identity)" 200
  [ -z "$(header content-encoding)" ] && pass "$path (identity): no Content-Encoding" || fail "$path (identity): unexpected Content-Encoding '$(header content-encoding)'"
  expect_header "$path (identity)" vary "Accept-Encoding"
  id_etag="$(header etag)"
  cp "$B" "$IDB"

  fetch "$path" "$accept" -H 'Accept-Encoding: br'
  expect_status "$path (br)" 200
  expect_header "$path (br)" content-encoding br
  expect_header "$path (br)" vary "Accept-Encoding"
  br_etag="$(header etag)"
  [ -n "$br_etag" ] && [ "$br_etag" != "$id_etag" ] && pass "$path (br): distinct ETag" || fail "$path (br): ETag '$br_etag' equals identity '$id_etag'"
  if command -v brotli >/dev/null 2>&1; then
    brotli -dc "$B" 2>/dev/null | cmp -s - "$IDB" && pass "$path (br): decodes to identity" || fail "$path (br): decoded body differs from identity"
  fi

  fetch "$path" "$accept" -H 'Accept-Encoding: gzip'
  expect_status "$path (gzip)" 200
  expect_header "$path (gzip)" content-encoding gzip
  expect_header "$path (gzip)" vary "Accept-Encoding"
  gz_etag="$(header etag)"
  [ -n "$gz_etag" ] && [ "$gz_etag" != "$id_etag" ] && [ "$gz_etag" != "$br_etag" ] && pass "$path (gzip): distinct ETag" || fail "$path (gzip): ETag '$gz_etag' collides with identity/br"
  gzip -dc "$B" 2>/dev/null | cmp -s - "$IDB" && pass "$path (gzip): decodes to identity" || fail "$path (gzip): decoded body differs from identity"
}
check_encodings / "$BROWSER"
check_encodings /docs/start/quickstart/ "$BROWSER"
check_encodings /docs/start/quickstart.md 'text/markdown'
check_encodings /llms.txt '*/*'
check_encodings /docs/llms.txt '*/*'

[ "$FAILED" -eq 0 ] && echo "check-the-site: every check passed for $ORIGIN" || echo "check-the-site: some checks FAILED for $ORIGIN"
exit "$FAILED"
