#!/usr/local/lib/mailinabox/env/bin/python3
"""
Certbot --manual-auth-hook / --manual-cleanup-hook helper for DNS-01 providers
that do not ship an Ubuntu apt certbot-dns-* plugin (Hetzner, Porkbun, GoDaddy,
DuckDNS, NeoServ/DirectAdmin SI, Domovanje/Hitrost cPanel SI, and CNAME-delegated
Cloudflare for Domenca/Slovenian registrars).

Reads credentials securely from $STORAGE_ROOT/ssl/ssl_settings.yaml (0600).
"""

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import rtyaml


def http_json(url, method="GET", headers=None, data=None, timeout=20):
	hdrs = {"User-Agent": "Mail-in-a-Box-ACME/1.0"}
	if headers:
		hdrs.update(headers)
	body = None
	if data is not None:
		if isinstance(data, (dict, list)):
			body = json.dumps(data).encode("utf-8")
			hdrs.setdefault("Content-Type", "application/json")
		elif isinstance(data, str):
			body = data.encode("utf-8")
		else:
			body = data
	req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
	try:
		with urllib.request.urlopen(req, timeout=timeout) as resp:
			raw = resp.read().decode("utf-8", "replace")
			try:
				return resp.status, json.loads(raw)
			except Exception:
				return resp.status, raw
	except urllib.error.HTTPError as e:
		raw = e.read().decode("utf-8", "replace")
		raise RuntimeError(f"HTTP {e.code} from {url}: {raw[:300]}") from e


def split_apex_and_sub(domain, known_zones=None):
	parts = domain.strip(".").split(".")
	if known_zones:
		for z in sorted(known_zones, key=len, reverse=True):
			z = z.strip(".")
			if domain == z:
				return z, ""
			if domain.endswith("." + z):
				return z, domain[: -(len(z) + 1)]
	if len(parts) <= 2:
		return domain.strip("."), ""
	return ".".join(parts[-2:]), ".".join(parts[:-2])


def handle_hetzner(action, domain, validation, creds):
	token = creds.get("api_token", "").strip()
	if not token:
		raise RuntimeError("Hetzner DNS API token is missing.")
	headers = {"Auth-API-Token": token}
	_, zdata = http_json("https://dns.hetzner.com/api/v1/zones", headers=headers)
	zones = {z["name"]: z["id"] for z in zdata.get("zones", [])}
	apex, sub = split_apex_and_sub(domain, list(zones.keys()))
	if apex not in zones:
		raise RuntimeError(f"Zone {apex} not found in Hetzner DNS.")
	zone_id = zones[apex]
	rec_name = f"_acme-challenge.{sub}" if sub else "_acme-challenge"

	if action == "auth":
		http_json(
			"https://dns.hetzner.com/api/v1/records",
			method="POST",
			headers=headers,
			data={"zone_id": zone_id, "type": "TXT", "name": rec_name, "value": f'"{validation}"', "ttl": 120},
		)
	else:
		_, rdata = http_json(f"https://dns.hetzner.com/api/v1/records?zone_id={zone_id}", headers=headers)
		for rec in rdata.get("records", []):
			if rec.get("type") == "TXT" and rec.get("name") == rec_name and validation in rec.get("value", ""):
				http_json(f"https://dns.hetzner.com/api/v1/records/{rec['id']}", method="DELETE", headers=headers)


def handle_porkbun(action, domain, validation, creds):
	apikey = creds.get("api_key", "").strip()
	secret = creds.get("secret_api_key", "").strip()
	if not apikey or not secret:
		raise RuntimeError("Porkbun API Key and Secret API Key are required.")
	apex, sub = split_apex_and_sub(domain)
	rec_name = f"_acme-challenge.{sub}" if sub else "_acme-challenge"
	auth = {"apikey": apikey, "secretapikey": secret}

	if action == "auth":
		payload = dict(auth, name=rec_name, type="TXT", content=validation, ttl="600")
		http_json(f"https://api.porkbun.com/api/json/v3/dns/create/{apex}", method="POST", data=payload)
	else:
		http_json(f"https://api.porkbun.com/api/json/v3/dns/deleteByNameType/{apex}/TXT/{rec_name}", method="POST", data=auth)


def handle_godaddy(action, domain, validation, creds):
	key = creds.get("api_key", "").strip()
	secret = creds.get("api_secret", "").strip()
	if not key or not secret:
		raise RuntimeError("GoDaddy API Key and Secret are required.")
	apex, sub = split_apex_and_sub(domain)
	rec_name = f"_acme-challenge.{sub}" if sub else "_acme-challenge"
	headers = {"Authorization": f"sso-key {key}:{secret}"}

	if action == "auth":
		http_json(
			f"https://api.godaddy.com/v1/domains/{apex}/records/TXT/{rec_name}",
			method="PUT",
			headers=headers,
			data=[{"data": validation, "ttl": 600}],
		)
	else:
		try:
			http_json(f"https://api.godaddy.com/v1/domains/{apex}/records/TXT/{rec_name}", method="DELETE", headers=headers)
		except Exception:
			pass


def handle_duckdns(action, domain, validation, creds):
	token = creds.get("api_token", "").strip()
	if not token:
		raise RuntimeError("DuckDNS token is required.")
	sub = domain.replace(".duckdns.org", "").split(".")[-1]
	params = {"domains": sub, "token": token, "txt": validation}
	if action == "cleanup":
		params["clear"] = "true"
	url = "https://www.duckdns.org/update?" + urllib.parse.urlencode(params)
	_, resp = http_json(url)
	if str(resp).strip() != "OK":
		raise RuntimeError(f"DuckDNS update failed: {resp}")


def handle_directadmin_si(action, domain, validation, creds):
	# DirectAdmin DNS API (commonly used by NeoServ and Slovenian hosting panels)
	host = creds.get("host", "").strip().rstrip("/")
	user = creds.get("username", "").strip()
	key = creds.get("login_key", "").strip()
	if not host or not user or not key:
		raise RuntimeError("DirectAdmin host URL, username, and login key are required.")
	if not host.startswith("http"):
		host = "https://" + host
	apex, sub = split_apex_and_sub(domain)
	rec_name = f"_acme-challenge.{sub}" if sub else "_acme-challenge"
	basic = base64.b64encode(f"{user}:{key}".encode("utf-8")).decode("ascii")
	headers = {"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"}

	if action == "auth":
		form = urllib.parse.urlencode({
			"domain": apex,
			"action": "add",
			"type": "TXT",
			"name": rec_name,
			"value": f'"{validation}"',
		})
	else:
		form = urllib.parse.urlencode({
			"domain": apex,
			"action": "select",
			"txtrecs0": f"name={rec_name}&value={validation}",
		})
	http_json(f"{host}/CMD_API_DNS_CONTROL", method="POST", headers=headers, data=form)


def handle_cpanel_si(action, domain, validation, creds):
	# cPanel UAPI DNS (used by Domovanje, Hitrost, Domenca cPanel hosting)
	host = creds.get("host", "").strip().rstrip("/")
	user = creds.get("username", "").strip()
	token = creds.get("api_token", "").strip()
	if not host or not user or not token:
		raise RuntimeError("cPanel host URL, username, and API token are required.")
	if not host.startswith("http"):
		host = "https://" + host
	apex, sub = split_apex_and_sub(domain)
	rec_name = f"_acme-challenge.{sub}.{apex}." if sub else f"_acme-challenge.{apex}."
	headers = {"Authorization": f"cpanel {user}:{token}"}

	if action == "auth":
		params = urllib.parse.urlencode({
			"zone": apex,
			"name": rec_name,
			"type": "TXT",
			"txtdata": validation,
			"ttl": "120",
		})
		http_json(f"{host}/execute/DNS/add_zone_record?{params}", headers=headers)
	else:
		_, parsed = http_json(f"{host}/execute/DNS/parse_zone?zone={urllib.parse.quote(apex)}", headers=headers)
		for row in parsed.get("data", []) if isinstance(parsed, dict) else []:
			if row.get("type") == "TXT" and rec_name.rstrip(".") in str(row.get("dname_b64", "") or row.get("name", "")):
				line = row.get("line_index")
				if line is not None:
					http_json(
						f"{host}/execute/DNS/remove_zone_record?zone={urllib.parse.quote(apex)}&line={line}",
						headers=headers,
					)


def handle_cname_cloudflare(action, domain, validation, creds, all_settings):
	# CNAME-delegated ACME for Slovenian hosts without API (Domenca / Domovanje / NeoServ):
	# User creates ONE CNAME: _acme-challenge.<domain> -> <sanitized>.<delegate_zone>
	# and this hook writes the TXT record inside <delegate_zone> via Cloudflare API!
	delegate_zone = creds.get("delegate_zone", "").strip().strip(".")
	token = creds.get("cloudflare_api_token", "").strip() or all_settings.get("cloudflare_api_token", "").strip()
	if not delegate_zone or not token:
		raise RuntimeError("Delegated Cloudflare zone and Cloudflare API token are required.")

	headers = {"Authorization": f"Bearer {token}"}
	_, zresp = http_json(
		f"https://api.cloudflare.com/client/v4/zones?name={urllib.parse.quote(delegate_zone)}",
		headers=headers,
	)
	zones = zresp.get("result", [])
	if not zones:
		raise RuntimeError(f"Cloudflare zone {delegate_zone} not found.")
	zone_id = zones[0]["id"]
	target_name = f"{domain.replace('.', '-')}.{delegate_zone}"

	if action == "auth":
		http_json(
			f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records",
			method="POST",
			headers=headers,
			data={"type": "TXT", "name": target_name, "content": validation, "ttl": 120},
		)
	else:
		_, rresp = http_json(
			f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type=TXT&name={urllib.parse.quote(target_name)}",
			headers=headers,
		)
		for rec in rresp.get("result", []):
			if rec.get("content") == validation:
				http_json(
					f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec['id']}",
					method="DELETE",
					headers=headers,
				)


def main():
	if len(sys.argv) < 3:
		sys.exit("Usage: dns_hooks.py <auth|cleanup> <provider>")
	action = sys.argv[1]
	provider = sys.argv[2]
	domain = os.environ.get("CERTBOT_DOMAIN", "")
	validation = os.environ.get("CERTBOT_VALIDATION", "")
	storage_root = os.environ.get("STORAGE_ROOT", "/home/user-data")
	prop_secs = int(os.environ.get("ACME_PROPAGATION_SECONDS", "25"))

	fn = os.path.join(storage_root, "ssl", "ssl_settings.yaml")
	with open(fn, encoding="utf-8") as f:
		settings = rtyaml.load(f) or {}

	creds = settings.get("credentials", {}).get(provider, {})

	if provider == "hetzner":
		handle_hetzner(action, domain, validation, creds)
	elif provider == "porkbun":
		handle_porkbun(action, domain, validation, creds)
	elif provider == "godaddy":
		handle_godaddy(action, domain, validation, creds)
	elif provider == "duckdns":
		handle_duckdns(action, domain, validation, creds)
	elif provider == "neoserv_si":
		handle_directadmin_si(action, domain, validation, creds)
	elif provider == "domovanje_si":
		handle_cpanel_si(action, domain, validation, creds)
	elif provider == "domenca_si":
		handle_cname_cloudflare(action, domain, validation, creds, settings)
	else:
		raise RuntimeError(f"Unsupported hook provider: {provider}")

	if action == "auth":
		time.sleep(max(10, min(prop_secs, 120)))


if __name__ == "__main__":
	main()
