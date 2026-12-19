#!/usr/bin/env bash
#
# End-to-end test of OWSEC OIDC login against the local Keycloak from
# wlan-cloud-ucentral-deploy/docker-compose/docker-compose.owsec-dev.yml.
#
#   docker compose -f docker-compose.yml -f docker-compose.owsec-dev.yml up -d --build owsec keycloak
#   ./oidc_e2e.sh
#
set -uo pipefail

OWSEC=${OWSEC:-https://localhost:16001}
KC=${KC:-http://localhost:8080/realms/openwifi}
RETURN_TO=${RETURN_TO:-http://localhost:3000/}
EXCHANGE_SECRET=${EXCHANGE_SECRET:-exchange-dev-secret}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
ok()   { echo "PASS: $*"; pass=$((pass+1)); }
bad()  { echo "FAIL: $*"; fail=$((fail+1)); }
check() { local desc=$1 expected=$2 actual=$3; [[ "$actual" == "$expected" ]] && ok "$desc" || bad "$desc (expected '$expected', got '$actual')"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
location() { grep -i '^location:' "$1" | tail -1 | sed 's/^[Ll]ocation: *//' | tr -d '\r'; }
status() { head -1 "$1" | awk '{print $2}'; }
qparam() { python3 -c "import sys,urllib.parse as u; print(u.parse_qs(u.urlparse(sys.argv[1]).query).get(sys.argv[2],[''])[0])" "$1" "$2"; }
urlenc() { python3 -c 'import sys,urllib.parse as u;print(u.quote(sys.argv[1],safe=""))' "$1"; }
# PKCE pair the UI would make: random verifier, S256 challenge
verifier() { python3 -c 'import secrets;print(secrets.token_urlsafe(48))'; }
challenge() { python3 -c 'import sys,hashlib,base64;print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).decode().rstrip("="))' "$1"; }

# start_login <name> <challenge>: GET /oidc/login with its own OWSEC cookie jar ($TMP/<name>.owsec).
# Leaves the IdP authorize URL in $TMP/<name>.auth
start_login() {
  local n=$1 ch=$2
  curl -sk -c "$TMP/$n.owsec" -b "$TMP/$n.owsec" -o /dev/null -D "$TMP/$n.h1" \
    "$OWSEC/api/v1/oidc/login?returnTo=$(urlenc "$RETURN_TO")&code_challenge=$ch"
  location "$TMP/$n.h1" > "$TMP/$n.auth"
}
# idp_login <name> <user> <password>: logs in at Keycloak, prints the OWSEC callback URL
idp_login() {
  local n=$1
  curl -s -c "$TMP/$n.kc" -b "$TMP/$n.kc" "$(cat "$TMP/$n.auth")" > "$TMP/$n.html"
  local action
  action=$(python3 -c "import re,html,sys; s=open(sys.argv[1]).read(); m=re.search(r'id=\"kc-form-login\"[^>]*action=\"([^\"]+)\"', s) or re.search(r'action=\"([^\"]+)\"', s); print(html.unescape(m.group(1)))" "$TMP/$n.html")
  curl -s -c "$TMP/$n.kc" -b "$TMP/$n.kc" -o /dev/null -D "$TMP/$n.h2" --data-urlencode username="$2" --data-urlencode password="$3" "$action"
  location "$TMP/$n.h2"
}
# callback <name> <url> [nocookie]: follows the callback, prints where OWSEC sends the browser
callback() {
  if [[ "${3:-}" == nocookie ]]; then
    curl -sk -o /dev/null -D "$TMP/$1.h3" "$2"
  else
    curl -sk -c "$TMP/$1.owsec" -b "$TMP/$1.owsec" -o /dev/null -D "$TMP/$1.h3" "$2"
  fi
  location "$TMP/$1.h3"
}
redeem() { # redeem <code> <verifier> -> http status, body in $TMP/tok.json
  curl -sk -o "$TMP/tok.json" -w '%{http_code}' -H 'Content-Type: application/json' \
    -d "{\"code\":\"$1\",\"code_verifier\":\"$2\"}" "$OWSEC/api/v1/oauth2?grant_type=oidc_code"
}

echo "== Redirect flow (alice, groups claim openwifi-admin via userinfo)"
V=$(verifier); CH=$(challenge "$V")
start_login a "$CH"
check "login redirects (302)" 302 "$(status "$TMP/a.h1")"
AUTH_URL=$(cat "$TMP/a.auth")
[[ "$AUTH_URL" == "$KC"/protocol/openid-connect/auth* ]] && ok "redirect goes to IdP authorize endpoint" || bad "authorize URL: $AUTH_URL"
[[ "$(qparam "$AUTH_URL" code_challenge_method)" == "S256" ]] && ok "PKCE S256 sent to the IdP" || bad "no PKCE"
grep -qi '^set-cookie: owsec_oidc=.*HttpOnly' "$TMP/a.h1" && ok "login sets HttpOnly state cookie" || bad "no state cookie"
CALLBACK=$(idp_login a alice alice)
[[ "$CALLBACK" == "$OWSEC"/api/v1/oidc/callback* ]] && ok "IdP redirects to OWSEC callback" || bad "callback: $CALLBACK"

[[ "$(callback a "$CALLBACK" nocookie)" == *oidc_error=invalid_state* ]] && ok "callback without the browser's cookie -> invalid_state" || bad "callback without cookie accepted"
BACK=$(callback a "$CALLBACK")
CODE=$(qparam "$BACK" oidc_code)
[[ -n "$CODE" ]] && ok "callback returns to UI with oidc_code" || bad "callback returned: $BACK"
grep -qi '^set-cookie: owsec_oidc=;' "$TMP/a.h3" && ok "callback clears the state cookie" || bad "state cookie not cleared"

check "oidc_code redeems for a token (200)" 200 "$(redeem "$CODE" "$V")"
TOKEN=$(json 'd["access_token"]' < "$TMP/tok.json")

curl -sk -H "Authorization: Bearer $TOKEN" "$OWSEC/api/v1/oauth2?me=true" > "$TMP/me.json"
check "token works (/oauth2?me=true email)" "alice@example.org" "$(json 'd["email"]' < "$TMP/me.json")"
check "role mapped from groups claim" "admin" "$(json 'd["userRole"]' < "$TMP/me.json")"

check "oidc_code is single use (403)" 403 "$(redeem "$CODE" "$V")"
check "password login refused for OIDC-only user (403)" 403 "$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"userId":"alice@example.org","password":""}' "$OWSEC/api/v1/oauth2")"
check "logout (DELETE /oauth2/{token})" 204 "$(curl -sk -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" "$OWSEC/api/v1/oauth2/$TOKEN")"

echo "== Login CSRF: a code only works with the verifier of the browser that started the login"
V2=$(verifier)
start_login b "$(challenge "$V2")"
CODE2=$(qparam "$(callback b "$(idp_login b alice alice)")" oidc_code)
[[ -n "$CODE2" ]] && ok "second login returns an oidc_code" || bad "no second code"
check "oidc_code with another browser's verifier (403)" 403 "$(redeem "$CODE2" "$V")"
check "that attempt used up the code (403)" 403 "$(redeem "$CODE2" "$V2")"

echo "== Account takeover: IdP user claiming the e-mail of the OWSEC root account"
start_login m "$(challenge "$(verifier)")"
BACK=$(callback m "$(idp_login m mallory mallory)")
[[ "$BACK" == *oidc_error=1510* ]] && ok "existing account is not linked (oidc_error=1510)" || bad "mallory: $BACK"

echo "== Redirect flow negative cases"
check "login without code_challenge (400)" 400 "$(curl -sk -o /dev/null -w '%{http_code}' "$OWSEC/api/v1/oidc/login?returnTo=$(urlenc "$RETURN_TO")")"
check "returnTo outside whitelist (400)" 400 "$(curl -sk -o /dev/null -w '%{http_code}' "$OWSEC/api/v1/oidc/login?returnTo=https%3A%2F%2Fevil.example.com%2F&code_challenge=$CH")"
curl -sk -o /dev/null -D "$TMP/h4" "$OWSEC/api/v1/oidc/callback?code=x&state=forged"
[[ "$(location "$TMP/h4")" == *oidc_error=invalid_state* ]] && ok "forged state -> oidc_error=invalid_state" || bad "forged state: $(location "$TMP/h4")"
curl -sk -o /dev/null -D "$TMP/h5" -H 'Cookie: owsec_oidc=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' "$OWSEC/api/v1/oidc/callback?code=x&state=forged"
[[ "$(location "$TMP/h5")" == *oidc_error=invalid_state* ]] && ok "forged state cookie -> oidc_error=invalid_state" || bad "forged cookie: $(location "$TMP/h5")"
for i in $(seq 1 30); do curl -sk -o /dev/null "$OWSEC/api/v1/oidc/login?returnTo=$(urlenc "$RETURN_TO")&code_challenge=$CH"; done
sleep 2 # past the per-client rate limit window
start_login d "$CH"
check "login still works after a burst of unauthenticated /oidc/login calls" 302 "$(status "$TMP/d.h1")"

echo "== Token exchange (bob via client nextauth, groups claim openwifi-noc in id_token)"
curl -s -d grant_type=password -d client_id=nextauth -d client_secret=nextauth-dev-secret \
  -d username=bob -d password=bob -d scope=openid "$KC/protocol/openid-connect/token" > "$TMP/kc.json"
ID_TOKEN=$(json 'd["id_token"]' < "$TMP/kc.json")
AT=$(json 'd["access_token"]' < "$TMP/kc.json")
X="$OWSEC/api/v1/oauth2?grant_type=urn:ietf:params:oauth:grant-type:token-exchange"

body() { printf '{"subject_token":"%s","subject_token_type":"urn:ietf:params:oauth:token-type:id_token","access_token":"%s","client_secret":"%s"}' "$1" "$2" "$3"; }

curl -sk -o "$TMP/x.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$(body "$ID_TOKEN" "$AT" "$EXCHANGE_SECRET")" "$X" > "$TMP/code"
check "exchange returns token (200)" 200 "$(cat "$TMP/code")"
XT=$(json 'd.get("access_token","")' < "$TMP/x.json")
curl -sk -H "Authorization: Bearer $XT" "$OWSEC/api/v1/oauth2?me=true" > "$TMP/me2.json"
check "exchanged token works" "bob@example.org" "$(json 'd["email"]' < "$TMP/me2.json")"
check "exchanged user role" "noc" "$(json 'd["userRole"]' < "$TMP/me2.json")"

check "wrong exchange secret (403)" 403 "$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$(body "$ID_TOKEN" "" wrong)" "$X")"
TAMPERED=$(python3 -c "
import sys,base64,json
h,p,s=sys.argv[1].split('.')
d=json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4)))
d['email']='mallory@example.org'
p=base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip('=')
print('.'.join([h,p,s]))" "$ID_TOKEN")
check "tampered id_token (403)" 403 "$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$(body "$TAMPERED" "" "$EXCHANGE_SECRET")" "$X")"
NONE_ALG=$(python3 -c "
import sys,base64,json
h,p,s=sys.argv[1].split('.')
h=base64.urlsafe_b64encode(json.dumps({'alg':'HS256','typ':'JWT'}).encode()).decode().rstrip('=')
print('.'.join([h,p,s]))" "$ID_TOKEN")
check "alg switched to HS256 (403)" 403 "$(curl -sk -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d "$(body "$NONE_ALG" "" "$EXCHANGE_SECRET")" "$X")"

echo
echo "passed: $pass, failed: $fail"
[[ $fail -eq 0 ]]
