#!/usr/bin/env python3
"""Add a confidential client 'authtest-mcp' (secret 'mcp-secret') to realm authtest with Keycloak's
standard token exchange (RFC 8693) enabled, plus an 'mcp-tool-server' client as an exchange audience.
User tokens already carry aud=authtest-mcp, which Keycloak requires of the requesting client."""
import json, urllib.request, urllib.parse
KC = "http://localhost:18080/keycloak"
def req(m, url, data=None, tok=None, form=False):
    b = None; h = {}
    if data is not None:
        b = urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    if tok: h["Authorization"] = "Bearer " + tok
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=b, method=m, headers=h)) as r:
            raw = r.read(); return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)
    except urllib.error.HTTPError as e: return e.code, e.read()[:200]
_, t = req("POST", f"{KC}/realms/master/protocol/openid-connect/token", {"username":"admin","password":"authtest-Adm1n-9f3c7b","grant_type":"password","client_id":"admin-cli"}, form=True)
T = t["access_token"]
print("authtest-mcp", req("POST", f"{KC}/admin/realms/authtest/clients", {"clientId":"authtest-mcp","enabled":True,"publicClient":False,"secret":"mcp-secret","standardFlowEnabled":False,"directAccessGrantsEnabled":False,"attributes":{"standard.token.exchange.enabled":"true"}}, T)[0])
print("mcp-tool-server", req("POST", f"{KC}/admin/realms/authtest/clients", {"clientId":"mcp-tool-server","enabled":True,"publicClient":False,"secret":"x","bearerOnly":False,"standardFlowEnabled":False}, T)[0])
# audience mapper so tokens minted for authtest-mcp may target mcp-tool-server
_, cs = req("GET", f"{KC}/admin/realms/authtest/clients?clientId=authtest-mcp", tok=T); cid = cs[0]["id"]
print("aud mapper", req("POST", f"{KC}/admin/realms/authtest/clients/{cid}/protocol-mappers/models", {"name":"aud-tool","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":"mcp-tool-server","access.token.claim":"true"}}, T)[0])
# The gateway's own OIDC client (agw) also exchanges: the oidc session's token has aud=agw.
_, cs = req("GET", f"{KC}/admin/realms/authtest/clients?clientId=agw", tok=T); agw = cs[0]
agw.setdefault("attributes", {})["standard.token.exchange.enabled"] = "true"
print("agw exchange", req("PUT", f"{KC}/admin/realms/authtest/clients/{agw['id']}", agw, T)[0])
print("agw aud mapper", req("POST", f"{KC}/admin/realms/authtest/clients/{agw['id']}/protocol-mappers/models", {"name":"aud-tool","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper","config":{"included.client.audience":"mcp-tool-server","access.token.claim":"true"}}, T)[0])
