#!/usr/local/lib/mailinabox/env/bin/python
# Utilities for installing and selecting SSL certificates.

import os, os.path, re, shutil, subprocess, tempfile

from utils import shell, safe_domain_name, sort_domains
import functools
import operator

def _cert_nvb(c):
	return c.not_valid_before_utc.replace(tzinfo=None) if hasattr(c, "not_valid_before_utc") else c.not_valid_before

def _cert_nva(c):
	return c.not_valid_after_utc.replace(tzinfo=None) if hasattr(c, "not_valid_after_utc") else c.not_valid_after

# SELECTING SSL CERTIFICATES FOR USE IN WEB

def get_ssl_certificates(env):
	# Scan all of the installed SSL certificates and map every domain
	# that the certificates are good for to the best certificate for
	# the domain.

	from cryptography.hazmat.primitives.asymmetric import dsa, rsa, ec
	from cryptography.x509 import Certificate

	# The certificates are all stored here:
	ssl_root = os.path.join(env["STORAGE_ROOT"], 'ssl')

	# List all of the files in the SSL directory and one level deep.
	def get_file_list():
		if not os.path.exists(ssl_root):
			return
		for fn in os.listdir(ssl_root):
			if fn == 'ssl_certificate.pem':
				# This is always a symbolic link
				# to the certificate to use for
				# PRIMARY_HOSTNAME. Don't let it
				# be eligible for use because we
				# could end up creating a symlink
				# to itself --- we want to find
				# the cert that it should be a
				# symlink to.
				continue
			fn = os.path.join(ssl_root, fn)
			if os.path.isfile(fn):
				yield fn
			elif os.path.isdir(fn):
				for fn1 in os.listdir(fn):
					fn1 = os.path.join(fn, fn1)
					if os.path.isfile(fn1):
						yield fn1

	# Remember stuff.
	private_keys = { }
	certificates = [ ]

	# Scan each of the files to find private keys and certificates.
	# We must load all of the private keys first before processing
	# certificates so that we can check that we have a private key
	# available before using a certificate.
	for fn in get_file_list():
		try:
			pem = load_pem(load_cert_chain(fn)[0])
		except ValueError:
			# Not a valid PEM format for a PEM type we care about.
			continue

		# Is it a certificate?
		if isinstance(pem, Certificate):
			certificates.append({ "filename": fn, "cert": pem })
		# It is a private key
		elif (isinstance(pem, (rsa.RSAPrivateKey, dsa.DSAPrivateKey, ec.EllipticCurvePrivateKey))):
			private_keys[pem.public_key().public_numbers()] = { "filename": fn, "key": pem }


	# Process the certificates.
	domains = { }
	for cert in certificates:
		# What domains is this certificate good for?
		cert_domains, primary_domain = get_certificate_domains(cert["cert"])
		cert["primary_domain"] = primary_domain

		# Is there a private key file for this certificate?
		private_key = private_keys.get(cert["cert"].public_key().public_numbers())
		if not private_key:
			continue
		cert["private_key"] = private_key

		# Add this cert to the list of certs usable for the domains.
		for domain in cert_domains:
			# The primary hostname can only use a certificate mapped
			# to the system private key.
			if domain == env['PRIMARY_HOSTNAME'] and cert["private_key"]["filename"] != os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_private_key.pem'):
				continue

			domains.setdefault(domain, []).append(cert)

	# Sort the certificates to prefer good ones.
	import datetime
	now = datetime.datetime.utcnow()
	ret = { }
	for domain, cert_list in domains.items():
		#for c in cert_list: print(domain, c.not_valid_before, c.not_valid_after, "("+str(now)+")", c.issuer, c.subject, c._filename)
		cert_list.sort(key = lambda cert : (
			# must be valid NOW
			_cert_nvb(cert["cert"]) <= now <= _cert_nva(cert["cert"]),

			# prefer one that is not self-signed
			cert["cert"].issuer != cert["cert"].subject,

			###########################################################
			# The above lines ensure that valid certificates are chosen
			# over invalid certificates. The lines below choose between
			# multiple valid certificates available for this domain.
			###########################################################

			# prefer one with the expiration furthest into the future so
			# that we can easily rotate to new certs as we get them
			_cert_nva(cert["cert"]),

			###########################################################
			# We always choose the certificate that is good for the
			# longest period of time. This is important for how we
			# provision certificates for Let's Encrypt. To ensure that
			# we don't re-provision every night, we have to ensure that
			# if we choose to provison a certificate that it will
			# *actually* be used so the provisioning logic knows it
			# doesn't still need to provision a certificate for the
			# domain.
			###########################################################

			# in case a certificate is installed in multiple paths,
			# prefer the... lexicographically last one?
			cert["filename"],

		), reverse=True)
		cert = cert_list.pop(0)
		ret[domain] = {
			"private-key": cert["private_key"]["filename"],
			"certificate": cert["filename"],
			"primary-domain": cert["primary_domain"],
			"certificate_object": cert["cert"],
			}

	return ret

def get_domain_ssl_files(domain, ssl_certificates, env, allow_missing_cert=False, use_main_cert=True):
	if use_main_cert or not allow_missing_cert:
		# Get the system certificate info.
		ssl_private_key = os.path.join(os.path.join(env["STORAGE_ROOT"], 'ssl', 'ssl_private_key.pem'))
		ssl_certificate = os.path.join(os.path.join(env["STORAGE_ROOT"], 'ssl', 'ssl_certificate.pem'))
		system_certificate = {
			"private-key": ssl_private_key,
			"certificate": ssl_certificate,
			"primary-domain": env['PRIMARY_HOSTNAME'],
			"certificate_object": load_pem(load_cert_chain(ssl_certificate)[0]),
		}

	if use_main_cert and domain == env['PRIMARY_HOSTNAME']:
		# The primary domain must use the server certificate because
		# it is hard-coded in some service configuration files.
		return system_certificate

	wildcard_domain = re.sub(r"^[^\.]+", "*", domain)
	if domain in ssl_certificates:
		return ssl_certificates[domain]
	if wildcard_domain in ssl_certificates:
		return ssl_certificates[wildcard_domain]
	if not allow_missing_cert:
		# No valid certificate is available for this domain! Return default files.
		return system_certificate
	# No valid certificate is available for this domain.
	return None


# PROVISIONING CERTIFICATES FROM LETSENCRYPT

import threading, uuid, time as _time

# Registry of supported ACME challenge providers (Top 10 Global + Top 3 Slovenian + Standard)
DNS_PROVIDERS = {
	"cloudflare": {
		"label": "Cloudflare DNS API (DNS-01)",
		"group": "Recommended",
		"mode": "certbot-plugin",
		"plugin": "dns-cloudflare",
		"apt_pkg": "python3-certbot-dns-cloudflare",
		"fields": [
			{"key": "api_token", "label": "Cloudflare API Token (Recommended)", "secret": True, "placeholder": "Scoped token with Zone:DNS:Edit & Zone:Read"},
			{"key": "email", "label": "Cloudflare Email (Legacy Global Key only)", "secret": False, "placeholder": "Optional if using API Token"},
			{"key": "api_key", "label": "Cloudflare Global API Key (Legacy)", "secret": True, "placeholder": "Optional if using API Token"},
		],
	},
	"route53": {
		"label": "Amazon Route 53 (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-route53",
		"apt_pkg": "python3-certbot-dns-route53",
		"fields": [
			{"key": "aws_access_key_id", "label": "AWS Access Key ID", "secret": False, "placeholder": "AKIA..."},
			{"key": "aws_secret_access_key", "label": "AWS Secret Access Key", "secret": True, "placeholder": "Secret key"},
		],
	},
	"digitalocean": {
		"label": "DigitalOcean DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-digitalocean",
		"apt_pkg": "python3-certbot-dns-digitalocean",
		"fields": [
			{"key": "api_token", "label": "DigitalOcean API Token", "secret": True, "placeholder": "dop_v1_..."},
		],
	},
	"google": {
		"label": "Google Cloud DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-google",
		"apt_pkg": "python3-certbot-dns-google",
		"fields": [
			{"key": "service_account_json", "label": "Service Account JSON", "secret": True, "textarea": True, "placeholder": "{ \"type\": \"service_account\", ... }"},
		],
	},
	"hetzner": {
		"label": "Hetzner DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "hook",
		"fields": [
			{"key": "api_token", "label": "Hetzner DNS API Token", "secret": True, "placeholder": "Auth-API-Token from dns.hetzner.com"},
		],
	},
	"ovh": {
		"label": "OVH DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-ovh",
		"apt_pkg": "python3-certbot-dns-ovh",
		"fields": [
			{"key": "endpoint", "label": "OVH Endpoint", "secret": False, "placeholder": "ovh-eu"},
			{"key": "application_key", "label": "Application Key", "secret": False, "placeholder": "App key"},
			{"key": "application_secret", "label": "Application Secret", "secret": True, "placeholder": "App secret"},
			{"key": "consumer_key", "label": "Consumer Key", "secret": True, "placeholder": "Consumer key"},
		],
	},
	"linode": {
		"label": "Akamai / Linode DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-linode",
		"apt_pkg": "python3-certbot-dns-linode",
		"fields": [
			{"key": "api_key", "label": "Linode Personal Access Token", "secret": True, "placeholder": "Token with Domains:Read/Write"},
		],
	},
	"porkbun": {
		"label": "Porkbun DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "hook",
		"fields": [
			{"key": "api_key", "label": "Porkbun API Key", "secret": False, "placeholder": "pk1_..."},
			{"key": "secret_api_key", "label": "Porkbun Secret API Key", "secret": True, "placeholder": "sk1_..."},
		],
	},
	"godaddy": {
		"label": "GoDaddy DNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "hook",
		"fields": [
			{"key": "api_key", "label": "GoDaddy API Key", "secret": False, "placeholder": "Production API key"},
			{"key": "api_secret", "label": "GoDaddy API Secret", "secret": True, "placeholder": "API secret"},
		],
	},
	"duckdns": {
		"label": "DuckDNS (DNS-01)",
		"group": "Top 10 Global DNS Providers",
		"mode": "hook",
		"fields": [
			{"key": "api_token", "label": "DuckDNS Token", "secret": True, "placeholder": "Token from duckdns.org"},
		],
	},
	"rfc2136": {
		"label": "RFC 2136 Dynamic DNS (TSIG)",
		"group": "Top 10 Global DNS Providers",
		"mode": "certbot-plugin",
		"plugin": "dns-rfc2136",
		"apt_pkg": "python3-certbot-dns-rfc2136",
		"fields": [
			{"key": "server", "label": "DNS Server IP/Host", "secret": False, "placeholder": "192.168.1.1"},
			{"key": "port", "label": "Port", "secret": False, "placeholder": "53"},
			{"key": "name", "label": "TSIG Key Name", "secret": False, "placeholder": "certbot."},
			{"key": "secret", "label": "TSIG Key Secret", "secret": True, "placeholder": "base64 secret"},
			{"key": "algorithm", "label": "Algorithm", "secret": False, "placeholder": "HMAC-SHA512"},
		],
	},
	"neoserv_si": {
		"label": "NeoServ / DirectAdmin (SI)",
		"group": "Slovenian Hosting Providers (SI)",
		"mode": "hook",
		"help": "Works with NeoServ and Slovenian DirectAdmin panels via Login Key (CMD_API_DNS_CONTROL).",
		"fields": [
			{"key": "host", "label": "DirectAdmin Panel URL", "secret": False, "placeholder": "https://server.neoserv.si:2222"},
			{"key": "username", "label": "DirectAdmin Username", "secret": False, "placeholder": "your_user"},
			{"key": "login_key", "label": "DirectAdmin Login Key", "secret": True, "placeholder": "Login key with DNS access"},
		],
	},
	"domovanje_si": {
		"label": "Domovanje / Hitrost / cPanel (SI)",
		"group": "Slovenian Hosting Providers (SI)",
		"mode": "hook",
		"help": "Works with Domovanje, Hitrost.com, and cPanel-based Slovenian hosts via cPanel UAPI Token.",
		"fields": [
			{"key": "host", "label": "cPanel URL", "secret": False, "placeholder": "https://cpanel.yourdomain.si:2083"},
			{"key": "username", "label": "cPanel Username", "secret": False, "placeholder": "cpanel_user"},
			{"key": "api_token", "label": "cPanel API Token", "secret": True, "placeholder": "Manage API Tokens in cPanel"},
		],
	},
	"domenca_si": {
		"label": "Domenca / SI Registrar (CNAME -> Cloudflare)",
		"group": "Slovenian Hosting Providers (SI)",
		"mode": "hook",
		"help": "For Domenca, Domovanje, or any SI registrar without a DNS API: add ONE CNAME at your registrar: _acme-challenge.<domain> -> <domain-with-dashes>.<delegate_zone> (hosted on Cloudflare).",
		"fields": [
			{"key": "delegate_zone", "label": "Cloudflare Delegate Zone", "secret": False, "placeholder": "e.g. example.com"},
			{"key": "cloudflare_api_token", "label": "Cloudflare API Token (optional, uses main CF token if blank)", "secret": True, "placeholder": "Leave blank to reuse main Cloudflare token"},
		],
	},
	"http": {
		"label": "Standard Let's Encrypt (HTTP-01 Webroot)",
		"group": "Standard",
		"mode": "http",
		"fields": [],
	},
	"manual": {
		"label": "Manual (Automatic Provisioning Disabled)",
		"group": "Standard",
		"mode": "manual",
		"fields": [],
	},
}

_PROVISION_JOBS = {}
_PROVISION_LOCK = threading.Lock()


def get_ssl_settings(env):
	import rtyaml
	fn = os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_settings.yaml')
	if not os.path.exists(fn):
		cfg = {}
	else:
		try:
			with open(fn, encoding="utf-8") as f:
				cfg = rtyaml.load(f)
				if not isinstance(cfg, dict):
					cfg = {}
		except Exception:
			cfg = {}

	cfg.setdefault("default_provider", "cloudflare")
	cfg.setdefault("cloudflare_api_token", "")
	cfg.setdefault("cloudflare_email", "")
	cfg.setdefault("cloudflare_api_key", "")
	cfg.setdefault("propagation_seconds", 25)
	cfg.setdefault("staging", False)
	cfg.setdefault("credentials", {})
	cfg.setdefault("domains", {})

	# Sync top-level Cloudflare fields into credentials["cloudflare"] for unified access
	cf_creds = cfg["credentials"].setdefault("cloudflare", {})
	if cfg.get("cloudflare_api_token") and not cf_creds.get("api_token"):
		cf_creds["api_token"] = cfg["cloudflare_api_token"]
	if cfg.get("cloudflare_email") and not cf_creds.get("email"):
		cf_creds["email"] = cfg["cloudflare_email"]
	if cfg.get("cloudflare_api_key") and not cf_creds.get("api_key"):
		cf_creds["api_key"] = cfg["cloudflare_api_key"]

	return cfg


def save_ssl_settings(settings, env):
	import rtyaml
	fn = os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_settings.yaml')
	os.makedirs(os.path.dirname(fn), exist_ok=True)

	# Keep top-level Cloudflare fields synced with credentials["cloudflare"]
	cf_creds = settings.setdefault("credentials", {}).setdefault("cloudflare", {})
	if settings.get("cloudflare_api_token"):
		cf_creds["api_token"] = settings["cloudflare_api_token"]
	elif cf_creds.get("api_token"):
		settings["cloudflare_api_token"] = cf_creds["api_token"]
	if settings.get("cloudflare_email"):
		cf_creds["email"] = settings["cloudflare_email"]
	elif cf_creds.get("email"):
		settings["cloudflare_email"] = cf_creds["email"]
	if settings.get("cloudflare_api_key"):
		cf_creds["api_key"] = settings["cloudflare_api_key"]
	elif cf_creds.get("api_key"):
		settings["cloudflare_api_key"] = cf_creds["api_key"]

	with open(fn, "w", encoding="utf-8") as f:
		rtyaml.dump(settings, f)
	os.chmod(fn, 0o600)

	# Write provider-specific INI/JSON credential files (0600)
	ssl_dir = os.path.join(env['STORAGE_ROOT'], 'ssl')
	cf_ini = os.path.join(ssl_dir, 'cloudflare.ini')
	token = cf_creds.get("api_token", "").strip()
	email = cf_creds.get("email", "").strip()
	key = cf_creds.get("api_key", "").strip()
	if token:
		with open(cf_ini, "w", encoding="utf-8") as f:
			f.write(f"dns_cloudflare_api_token = {token}\n")
		os.chmod(cf_ini, 0o600)
	elif email and key:
		with open(cf_ini, "w", encoding="utf-8") as f:
			f.write(f"dns_cloudflare_email = {email}\ndns_cloudflare_api_key = {key}\n")
		os.chmod(cf_ini, 0o600)

	# Write other certbot-plugin credential files if populated
	creds = settings.get("credentials", {})
	if creds.get("digitalocean", {}).get("api_token"):
		p = os.path.join(ssl_dir, "digitalocean.ini")
		with open(p, "w", encoding="utf-8") as f:
			f.write(f"dns_digitalocean_token = {creds['digitalocean']['api_token'].strip()}\n")
		os.chmod(p, 0o600)
	if creds.get("linode", {}).get("api_key"):
		p = os.path.join(ssl_dir, "linode.ini")
		with open(p, "w", encoding="utf-8") as f:
			f.write(f"dns_linode_key = {creds['linode']['api_key'].strip()}\ndns_linode_version = 4\n")
		os.chmod(p, 0o600)
	if creds.get("ovh", {}).get("application_key"):
		ovh = creds["ovh"]
		p = os.path.join(ssl_dir, "ovh.ini")
		with open(p, "w", encoding="utf-8") as f:
			f.write(
				f"dns_ovh_endpoint = {ovh.get('endpoint', 'ovh-eu').strip() or 'ovh-eu'}\n"
				f"dns_ovh_application_key = {ovh.get('application_key', '').strip()}\n"
				f"dns_ovh_application_secret = {ovh.get('application_secret', '').strip()}\n"
				f"dns_ovh_consumer_key = {ovh.get('consumer_key', '').strip()}\n"
			)
		os.chmod(p, 0o600)
	if creds.get("google", {}).get("service_account_json"):
		p = os.path.join(ssl_dir, "google-dns.json")
		with open(p, "w", encoding="utf-8") as f:
			f.write(creds["google"]["service_account_json"].strip() + "\n")
		os.chmod(p, 0o600)
	if creds.get("rfc2136", {}).get("server"):
		rfc = creds["rfc2136"]
		p = os.path.join(ssl_dir, "rfc2136.ini")
		with open(p, "w", encoding="utf-8") as f:
			f.write(
				f"dns_rfc2136_server = {rfc.get('server', '').strip()}\n"
				f"dns_rfc2136_port = {rfc.get('port', '53').strip() or '53'}\n"
				f"dns_rfc2136_name = {rfc.get('name', '').strip()}\n"
				f"dns_rfc2136_secret = {rfc.get('secret', '').strip()}\n"
				f"dns_rfc2136_algorithm = {rfc.get('algorithm', 'HMAC-SHA512').strip() or 'HMAC-SHA512'}\n"
			)
		os.chmod(p, 0o600)


def is_provider_configured(provider, ssl_settings, env):
	if provider in {"http", "manual"}:
		return True
	pdef = DNS_PROVIDERS.get(provider)
	if not pdef:
		return False
	creds = ssl_settings.get("credentials", {}).get(provider, {})
	if provider == "cloudflare":
		cf_ini = os.path.join(env['STORAGE_ROOT'], 'ssl', 'cloudflare.ini')
		return os.path.exists(cf_ini) or bool(creds.get("api_token")) or bool(creds.get("email") and creds.get("api_key"))
	if provider == "domenca_si":
		has_cf = is_provider_configured("cloudflare", ssl_settings, env) or bool(creds.get("cloudflare_api_token"))
		return bool(creds.get("delegate_zone")) and has_cf
	return all(bool(creds.get(f["key"], "").strip()) for f in pdef.get("fields", []))


def test_provider_credentials(provider, env):
	import urllib.request, urllib.error, json as _json
	settings = get_ssl_settings(env)
	if provider not in DNS_PROVIDERS:
		return {"ok": False, "message": f"Unknown provider: {provider}"}
	if provider in {"http", "manual"}:
		return {"ok": True, "message": f"{DNS_PROVIDERS[provider]['label']} requires no API credentials."}
	if not is_provider_configured(provider, settings, env):
		return {"ok": False, "message": f"Required credentials for {DNS_PROVIDERS[provider]['label']} are not saved yet."}

	if provider in {"cloudflare", "domenca_si"}:
		token = settings.get("credentials", {}).get("cloudflare", {}).get("api_token", "").strip()
		if provider == "domenca_si":
			token = settings.get("credentials", {}).get("domenca_si", {}).get("cloudflare_api_token", "").strip() or token
		if not token:
			return {"ok": True, "message": "Legacy Global API Key is configured (token verify endpoint applies to API Tokens only)."}
		req = urllib.request.Request(
			"https://api.cloudflare.com/client/v4/user/tokens/verify",
			headers={"Authorization": f"Bearer {token}", "User-Agent": "Mail-in-a-Box/1.0"}
		)
		try:
			with urllib.request.urlopen(req, timeout=10) as resp:
				data = _json.loads(resp.read().decode("utf-8"))
				if data.get("success") and data.get("result", {}).get("status") == "active":
					return {"ok": True, "message": "Cloudflare API Token is valid and active!"}
				return {"ok": False, "message": "Cloudflare rejected token: " + str(data.get("errors") or data)}
		except Exception as e:
			return {"ok": False, "message": f"Cloudflare verification failed: {e}"}

	pdef = DNS_PROVIDERS[provider]
	if pdef.get("mode") == "certbot-plugin":
		pkg = pdef.get("apt_pkg")
		out = subprocess.run(["certbot", "plugins"], capture_output=True, text=True)
		if pdef["plugin"] not in (out.stdout + out.stderr):
			return {"ok": False, "message": f"Credentials saved, but Certbot plugin '{pdef['plugin']}' is not installed yet. Run: sudo apt-get install -y {pkg}"}
	return {"ok": True, "message": f"Credentials for {pdef['label']} are configured and ready."}


def get_certificates_to_provision(env, limit_domains=None, show_valid_certs=True, force=False):
	from web_update import get_web_domains
	from status_checks import query_dns, normalize_ip

	ssl_settings = get_ssl_settings(env)
	existing_certs = get_ssl_certificates(env)

	plausible_web_domains = get_web_domains(env, exclude_dns_elsewhere=False)
	actual_web_domains = get_web_domains(env)

	domains_to_provision = set()
	domains_cant_provision = { }

	for domain in plausible_web_domains:
		if limit_domains and domain not in limit_domains:
			continue

		provider = ssl_settings.get("domains", {}).get(domain, {}).get("provider") or ssl_settings.get("default_provider", "cloudflare")
		if provider not in DNS_PROVIDERS:
			provider = "cloudflare"

		if provider == "manual":
			domains_cant_provision[domain] = "Automatic TLS certificate provisioning is disabled for this domain (set to manual)."
			continue

		if provider != "http":
			if not is_provider_configured(provider, ssl_settings, env):
				domains_cant_provision[domain] = f"{DNS_PROVIDERS[provider]['label']} credentials have not been configured in TLS settings."
				continue
		else:
			if domain not in actual_web_domains:
				domains_cant_provision[domain] = "The domain has a custom DNS A/AAAA record that points elsewhere, so HTTP-01 provisioning cannot verify it here (switch this domain to Cloudflare/DNS-01)."
				continue

			bad_dns = []
			for rtype, value in [("A", env["PUBLIC_IP"]), ("AAAA", env.get("PUBLIC_IPV6"))]:
				if not value: continue
				response = query_dns(domain, rtype)
				if response != normalize_ip(value):
					bad_dns.append(f"{response} ({rtype})")

			if bad_dns:
				domains_cant_provision[domain] = "The domain name does not resolve to this machine: " + (", ".join(bad_dns)) + "."
				continue

		if not force:
			existing_cert = get_domain_ssl_files(domain, existing_certs, env, use_main_cert=False, allow_missing_cert=True)
			if existing_cert:
				existing_cert_check = check_certificate(domain, existing_cert['certificate'], existing_cert['private-key'],
					warn_if_expiring_soon=14)
				if existing_cert_check[0] == "OK":
					if show_valid_certs:
						domains_cant_provision[domain] = "The domain has a valid certificate already. ({} Certificate: {}, private key {})".format(
							existing_cert_check[1],
							existing_cert['certificate'],
							existing_cert['private-key'])
					continue

		domains_to_provision.add(domain)

	return (domains_to_provision, domains_cant_provision)


def _build_certbot_command(provider, domain_list, csr_path, out_dir, cert_file, account_path, webroot, ssl_settings, env, staging=False):
	pdef = DNS_PROVIDERS.get(provider, DNS_PROVIDERS["cloudflare"])
	prop_secs = str(max(10, min(int(ssl_settings.get("propagation_seconds", 25) or 25), 120)))
	ssl_dir = os.path.join(env['STORAGE_ROOT'], 'ssl')

	cmd = [
		"certbot", "certonly", "--non-interactive",
		"-d", ",".join(domain_list),
		"--csr", csr_path,
		"--cert-path", os.path.join(out_dir, 'cert'),
		"--chain-path", os.path.join(out_dir, 'chain'),
		"--fullchain-path", cert_file,
		"--config-dir", account_path,
	]
	if staging or ssl_settings.get("staging", False):
		cmd.append("--staging")

	cmd_env = dict(os.environ)
	cmd_env["STORAGE_ROOT"] = env["STORAGE_ROOT"]
	cmd_env["ACME_PROPAGATION_SECONDS"] = prop_secs

	if provider == "http":
		cmd += ["--webroot", "--webroot-path", webroot]
	elif provider == "cloudflare":
		cmd += ["--dns-cloudflare", "--dns-cloudflare-credentials", os.path.join(ssl_dir, "cloudflare.ini"), "--dns-cloudflare-propagation-seconds", prop_secs]
	elif provider == "route53":
		creds = ssl_settings.get("credentials", {}).get("route53", {})
		cmd_env["AWS_ACCESS_KEY_ID"] = creds.get("aws_access_key_id", "").strip()
		cmd_env["AWS_SECRET_ACCESS_KEY"] = creds.get("aws_secret_access_key", "").strip()
		cmd += ["--dns-route53"]
	elif provider == "digitalocean":
		cmd += ["--dns-digitalocean", "--dns-digitalocean-credentials", os.path.join(ssl_dir, "digitalocean.ini"), "--dns-digitalocean-propagation-seconds", prop_secs]
	elif provider == "google":
		cmd += ["--dns-google", "--dns-google-credentials", os.path.join(ssl_dir, "google-dns.json"), "--dns-google-propagation-seconds", prop_secs]
	elif provider == "ovh":
		cmd += ["--dns-ovh", "--dns-ovh-credentials", os.path.join(ssl_dir, "ovh.ini"), "--dns-ovh-propagation-seconds", prop_secs]
	elif provider == "linode":
		cmd += ["--dns-linode", "--dns-linode-credentials", os.path.join(ssl_dir, "linode.ini"), "--dns-linode-propagation-seconds", prop_secs]
	elif provider == "rfc2136":
		cmd += ["--dns-rfc2136", "--dns-rfc2136-credentials", os.path.join(ssl_dir, "rfc2136.ini"), "--dns-rfc2136-propagation-seconds", prop_secs]
	elif pdef.get("mode") == "hook":
		hook_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dns_hooks.py")
		cmd += [
			"--manual",
			"--preferred-challenges", "dns",
			"--manual-auth-hook", f"{hook_script} auth {provider}",
			"--manual-cleanup-hook", f"{hook_script} cleanup {provider}",
		]
	else:
		raise ValueError(f"Unsupported provider: {provider}")

	return cmd, cmd_env


def provision_certificates(env, limit_domains, staging=False, force=False, progress_cb=None):
	ssl_settings = get_ssl_settings(env)

	domains, domains_cant_provision = get_certificates_to_provision(env, limit_domains=limit_domains, force=force)

	ret = []
	for domain, error in domains_cant_provision.items():
		ret.append({
			"domains": [domain],
			"log": [error],
			"result": "skipped",
		})

	# Group domains by parent zone and provider
	from dns_update import get_dns_zones
	certs = {}
	zones = [z for z, _zf in get_dns_zones(env)]

	for domain in sort_domains(domains, env):
		prov = ssl_settings.get("domains", {}).get(domain, {}).get("provider") or ssl_settings.get("default_provider", "cloudflare")
		if prov not in DNS_PROVIDERS or prov == "manual":
			prov = "cloudflare"

		parent = domain
		for z in zones:
			if domain == z or domain.endswith("." + z):
				parent = z
				break

		bucket = certs.setdefault((parent, prov), [[]])
		if len(bucket[-1]) >= 100:
			bucket.append([])
		bucket[-1].append(domain)

	cert_groups = [grp for buckets in certs.values() for grp in buckets if grp]

	account_path = os.path.join(env['STORAGE_ROOT'], 'ssl/lets_encrypt')
	os.makedirs(account_path, exist_ok=True)

	total = len(cert_groups)
	for idx, domain_list in enumerate(cert_groups, 1):
		provider = ssl_settings.get("domains", {}).get(domain_list[0], {}).get("provider") or ssl_settings.get("default_provider", "cloudflare")
		if progress_cb:
			progress_cb(f"[{idx}/{total}] Requesting certificate for {', '.join(domain_list)} via {provider}...")

		ret.append({
			"domains": domain_list,
			"log": [],
		})
		try:
			key_file = os.path.join(env['STORAGE_ROOT'], 'ssl', 'ssl_private_key.pem')
			with tempfile.NamedTemporaryFile() as csr_file:
				from cryptography import x509
				from cryptography.hazmat.backends import default_backend
				from cryptography.hazmat.primitives.serialization import Encoding
				from cryptography.hazmat.primitives import hashes
				from cryptography.x509.oid import NameOID
				builder = x509.CertificateSigningRequestBuilder()
				builder = builder.subject_name(x509.Name([ x509.NameAttribute(NameOID.COMMON_NAME, domain_list[0]) ]))
				builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
				builder = builder.add_extension(x509.SubjectAlternativeName(
					[x509.DNSName(d) for d in domain_list]
				), critical=False)
				request = builder.sign(load_pem(load_cert_chain(key_file)[0]), hashes.SHA256(), default_backend())
				with open(csr_file.name, "wb") as f:
					f.write(request.public_bytes(Encoding.PEM))

				webroot = os.path.join(account_path, 'webroot')
				os.makedirs(webroot, exist_ok=True)
				with tempfile.TemporaryDirectory() as d:
					cert_file = os.path.join(d, 'cert_and_chain.pem')
					print("Provisioning TLS certificates for " + ", ".join(domain_list) + f" via {provider}.")

					certbot_cmd, certbot_env = _build_certbot_command(
						provider, domain_list, csr_file.name, d, cert_file, account_path, webroot, ssl_settings, env, staging=staging
					)
					certbotret = subprocess.check_output(certbot_cmd, stderr=subprocess.STDOUT, env=certbot_env, timeout=300).decode("utf8", "replace")
					if not (staging or ssl_settings.get("staging", False)):
						install_cert_copy_file(cert_file, env)

			ret[-1]["log"].append(certbotret)
			ret[-1]["result"] = "staged" if (staging or ssl_settings.get("staging", False)) else "installed"
		except subprocess.TimeoutExpired:
			ret[-1]["log"].append("Certbot timed out after 300 seconds.")
			ret[-1]["result"] = "error"
		except subprocess.CalledProcessError as e:
			ret[-1]["log"].append(e.output.decode("utf8", "replace"))
			ret[-1]["result"] = "error"
		except Exception as e:
			ret[-1]["log"].append(str(e))
			ret[-1]["result"] = "error"

	if not (staging or ssl_settings.get("staging", False)) and cert_groups:
		if progress_cb:
			progress_cb("Reloading web & mail services with updated certificates...")
		ret.extend(post_install_func(env))

	return ret


def start_provision_job(env, limit_domains=None, staging=False, force=False):
	job_id = uuid.uuid4().hex[:12]
	job = {
		"job_id": job_id,
		"status": "running",
		"started_at": _time.strftime("%Y-%m-%d %H:%M:%S"),
		"finished_at": None,
		"progress": ["Starting TLS certificate provisioning..."],
		"requests": [],
		"error": None,
	}
	with _PROVISION_LOCK:
		# Keep at most 10 recent jobs in memory
		if len(_PROVISION_JOBS) > 10:
			oldest = list(_PROVISION_JOBS.keys())[0]
			_PROVISION_JOBS.pop(oldest, None)
		_PROVISION_JOBS[job_id] = job

	def _worker():
		try:
			def cb(msg):
				with _PROVISION_LOCK:
					job["progress"].append(msg)
			res = provision_certificates(env, limit_domains=limit_domains, staging=staging, force=force, progress_cb=cb)
			with _PROVISION_LOCK:
				job["requests"] = res
				job["status"] = "done"
				job["finished_at"] = _time.strftime("%Y-%m-%d %H:%M:%S")
		except Exception as e:
			with _PROVISION_LOCK:
				job["error"] = str(e)
				job["status"] = "error"
				job["finished_at"] = _time.strftime("%Y-%m-%d %H:%M:%S")

	t = threading.Thread(target=_worker, daemon=True)
	t.start()
	return job


def get_provision_job(job_id):
	with _PROVISION_LOCK:
		job = _PROVISION_JOBS.get(job_id)
		return dict(job) if job else None

def provision_certificates_cmdline():
	import sys
	from exclusiveprocess import Lock

	from utils import load_environment

	Lock(die=True).forever()
	env = load_environment()

	quiet = False
	domains = []

	for arg in sys.argv[1:]:
		if arg == "-q":
			quiet = True
		else:
			domains.append(arg)

	# Go.
	status = provision_certificates(env, limit_domains=domains)

	# Show what happened.
	for request in status:
		if isinstance(request, str):
			print(request)
		else:
			if quiet and request['result'] == 'skipped':
				continue
			print(request['result'] + ":", ", ".join(request['domains']) + ":")
			for line in request["log"]:
				print(line)
			print()


# INSTALLING A NEW CERTIFICATE FROM THE CONTROL PANEL

def create_csr(domain, ssl_key, country_code, env):
	return shell("check_output", [
				"openssl", "req", "-new",
				"-key", ssl_key,
				"-sha256",
				"-subj", f"/C={country_code}/CN={domain}"])

def install_cert(domain, ssl_cert, ssl_chain, env, raw=False):
	# Write the combined cert+chain to a temporary path and validate that it is OK.
	# The certificate always goes above the chain.
	import tempfile
	fd, fn = tempfile.mkstemp('.pem')
	os.write(fd, (ssl_cert + '\n' + ssl_chain).encode("ascii"))
	os.close(fd)

	# Do validation on the certificate before installing it.
	ssl_private_key = os.path.join(os.path.join(env["STORAGE_ROOT"], 'ssl', 'ssl_private_key.pem'))
	cert_status, cert_status_details = check_certificate(domain, fn, ssl_private_key)
	if cert_status != "OK":
		if cert_status == "SELF-SIGNED":
			cert_status = "This is a self-signed certificate. I can't install that."
		os.unlink(fn)
		if cert_status_details is not None:
			cert_status += " " + cert_status_details
		return cert_status

	# Copy certificate into ssl directory.
	install_cert_copy_file(fn, env)

	# Run post-install steps.
	ret = post_install_func(env)
	if raw: return ret
	return "\n".join(ret)


def install_cert_copy_file(fn, env):
	# Where to put it?
	# Make a unique path for the certificate.
	from cryptography.hazmat.primitives import hashes
	from binascii import hexlify
	cert = load_pem(load_cert_chain(fn)[0])
	_all_domains, cn = get_certificate_domains(cert)
	path = "{}-{}-{}.pem".format(
		safe_domain_name(cn), # common name, which should be filename safe because it is IDNA-encoded, but in case of a malformed cert make sure it's ok to use as a filename
		_cert_nva(cert).date().isoformat().replace("-", ""), # expiration date
		hexlify(cert.fingerprint(hashes.SHA256())).decode("ascii")[0:8], # fingerprint prefix
		)
	ssl_certificate = os.path.join(os.path.join(env["STORAGE_ROOT"], 'ssl', path))

	# Install the certificate.
	os.makedirs(os.path.dirname(ssl_certificate), exist_ok=True)
	shutil.move(fn, ssl_certificate)


def post_install_func(env):
	ret = []

	# Get the certificate to use for PRIMARY_HOSTNAME.
	ssl_certificates = get_ssl_certificates(env)
	cert = get_domain_ssl_files(env['PRIMARY_HOSTNAME'], ssl_certificates, env, use_main_cert=False)
	if not cert:
		# Ruh-row, we don't have any certificate usable
		# for the primary hostname.
		ret.append("there is no valid certificate for " + env['PRIMARY_HOSTNAME'])

	# Symlink the best cert for PRIMARY_HOSTNAME to the system
	# certificate path, which is hard-coded for various purposes, and then
	# restart postfix and dovecot.
	system_ssl_certificate = os.path.join(os.path.join(env["STORAGE_ROOT"], 'ssl', 'ssl_certificate.pem'))
	if cert and os.readlink(system_ssl_certificate) != cert['certificate']:
		# Update symlink.
		ret.append("updating primary certificate")
		ssl_certificate = cert['certificate']
		os.unlink(system_ssl_certificate)
		os.symlink(ssl_certificate, system_ssl_certificate)

		# Restart postfix and dovecot so they pick up the new file.
		shell('check_call', ["/usr/sbin/service", "postfix", "restart"])
		shell('check_call', ["/usr/sbin/service", "dovecot", "restart"])
		ret.append("mail services restarted")

		# The DANE TLSA record will remain valid so long as the private key
		# hasn't changed. We don't ever change the private key automatically.
		# If the user does it, they must manually update DNS.

	# Update the web configuration so nginx picks up the new certificate file.
	from web_update import do_web_update
	ret.append( do_web_update(env) )

	return ret

# VALIDATION OF CERTIFICATES

def check_certificate(domain, ssl_certificate, ssl_private_key, warn_if_expiring_soon=10, rounded_time=False, just_check_domain=False):
	# Check that the ssl_certificate & ssl_private_key files are good
	# for the provided domain.

	from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec
	from cryptography.x509 import Certificate

	# The ssl_certificate file may contain a chain of certificates. We'll
	# need to split that up before we can pass anything to openssl or
	# parse them in Python. Parse it with the cryptography library.
	try:
		ssl_cert_chain = load_cert_chain(ssl_certificate)
		cert = load_pem(ssl_cert_chain[0])
		if not isinstance(cert, Certificate): raise ValueError("This is not a certificate file.")
	except ValueError as e:
		return (f"There is a problem with the certificate file: {e!s}", None)

	# First check that the domain name is one of the names allowed by
	# the certificate.
	if domain is not None:
		certificate_names, _cert_primary_name = get_certificate_domains(cert)

		# Check that the domain appears among the acceptable names, or a wildcard
		# form of the domain name (which is a stricter check than the specs but
		# should work in normal cases).
		wildcard_domain = re.sub(r"^[^\.]+", "*", domain)
		if domain not in certificate_names and wildcard_domain not in certificate_names:
			return ("The certificate is for the wrong domain name. It is for {}.".format(", ".join(sorted(certificate_names))), None)

	# Second, check that the certificate matches the private key.
	if ssl_private_key is not None:
		try:
			with open(ssl_private_key, 'rb') as f:
				priv_key = load_pem(f.read())
		except ValueError as e:
			return (f"The private key file {ssl_private_key} is not a private key file: {e!s}", None)

		if (not isinstance(priv_key, rsa.RSAPrivateKey)
			and not isinstance(priv_key, dsa.DSAPrivateKey)
			and not isinstance(priv_key, ec.EllipticCurvePrivateKey)):
			return (f"The private key file {ssl_private_key} is not a private key file.", None)

		if priv_key.public_key().public_numbers() != cert.public_key().public_numbers():
			return (f"The certificate does not correspond to the private key at {ssl_private_key}.", None)

		# We could also use the openssl command line tool to get the modulus
		# listed in each file. The output of each command below looks like "Modulus=XXXXX".
		# $ openssl rsa -inform PEM -noout -modulus -in ssl_private_key
		# $ openssl x509 -in ssl_certificate -noout -modulus

	# Third, check if the certificate is self-signed. Return a special flag string.
	if cert.issuer == cert.subject:
		return ("SELF-SIGNED", None)

	# When selecting which certificate to use for non-primary domains, we check if the primary
	# certificate or a www-parent-domain certificate is good for the domain. There's no need
	# to run extra checks beyond this point.
	if just_check_domain:
		return ("OK", None)

	# Check that the certificate hasn't expired. The datetimes returned by the
	# certificate are 'naive' and in UTC. We need to get the current time in UTC.
	import datetime
	now = datetime.datetime.utcnow()
	nvb = _cert_nvb(cert)
	nva = _cert_nva(cert)
	if not(nvb <= now <= nva):
		return (f"The certificate has expired or is not yet valid. It is valid from {nvb} to {nva}.", None)

	# Next validate that the certificate is valid. This checks whether the certificate
	# is self-signed, that the chain of trust makes sense, that it is signed by a CA
	# that Ubuntu has installed on this machine's list of CAs, and I think that it hasn't
	# expired.

	# The certificate chain has to be passed separately and is given via STDIN.
	# This command returns a non-zero exit status in most cases, so trap errors.
	retcode, verifyoutput = shell('check_output', [
		"openssl",
		"verify", "-verbose",
		"-purpose", "sslserver", "-policy_check",]
		+ ([] if len(ssl_cert_chain) == 1 else ["-untrusted", "/proc/self/fd/0"])
		+ [ssl_certificate],
		input=b"\n\n".join(ssl_cert_chain[1:]),
		trap=True)

	if "self signed" in verifyoutput:
		# Certificate is self-signed. Probably we detected this above.
		return ("SELF-SIGNED", None)

	if retcode != 0:
		if "unable to get local issuer certificate" in verifyoutput:
			return (f"The certificate is missing an intermediate chain or the intermediate chain is incorrect or incomplete. ({verifyoutput})", None)

		# There is some unknown problem. Return the `openssl verify` raw output.
		return ("There is a problem with the certificate.", verifyoutput.strip())

	# `openssl verify` returned a zero exit status so the cert is currently
	# good.

	# But is it expiring soon?
	cert_expiration_date = _cert_nva(cert)
	ndays = (cert_expiration_date-now).days
	if not rounded_time or ndays <= 10:
		# Yikes better renew soon!
		expiry_info = "The certificate expires in %d days on %s." % (ndays, cert_expiration_date.date().isoformat())
	else:
		# We'll renew it with Lets Encrypt.
		expiry_info = f"The certificate expires on {cert_expiration_date.date().isoformat()}."

	if warn_if_expiring_soon and ndays <= warn_if_expiring_soon:
		# Warn on day 10 to give 4 days for us to automatically renew the
		# certificate, which occurs on day 14.
		return ("The certificate is expiring soon: " + expiry_info, None)

	# Return the special OK code.
	return ("OK", expiry_info)

def load_cert_chain(pemfile):
	# A certificate .pem file may contain a chain of certificates.
	# Load the file and split them apart.
	re_pem = rb"(-+BEGIN (?:.+)-+[\r\n]+(?:[A-Za-z0-9+/=]{1,64}[\r\n]+)+-+END (?:.+)-+[\r\n]+)"
	with open(pemfile, "rb") as f:
		pem = f.read() + b"\n" # ensure trailing newline
		pemblocks = re.findall(re_pem, pem)
		if len(pemblocks) == 0:
			msg = "File does not contain valid PEM data."
			raise ValueError(msg)
		return pemblocks

def load_pem(pem):
	# Parse a "---BEGIN .... END---" PEM string and return a Python object for it
	# using classes from the cryptography package.
	from cryptography.x509 import load_pem_x509_certificate
	from cryptography.hazmat.primitives import serialization
	from cryptography.hazmat.backends import default_backend
	pem_type = re.match(b"-+BEGIN (.*?)-+[\r\n]", pem)
	if pem_type is None:
		msg = "File is not a valid PEM-formatted file."
		raise ValueError(msg)
	pem_type = pem_type.group(1)
	if pem_type.endswith(b"PRIVATE KEY"):
		return serialization.load_pem_private_key(pem, password=None, backend=default_backend())
	if pem_type == b"CERTIFICATE":
		return load_pem_x509_certificate(pem, default_backend())
	raise ValueError("Unsupported PEM object type: " + pem_type.decode("ascii", "replace"))

def get_certificate_domains(cert):
	from cryptography.x509 import DNSName, ExtensionNotFound, OID_COMMON_NAME, OID_SUBJECT_ALTERNATIVE_NAME
	import idna

	names = set()
	cn = None

	# The domain may be found in the Subject Common Name (CN). This comes back as an IDNA (ASCII)
	# string, which is the format we store domains in - so good.
	try:
		cn = cert.subject.get_attributes_for_oid(OID_COMMON_NAME)[0].value
		names.add(cn)
	except IndexError:
		# No common name? Certificate is probably generated incorrectly.
		# But we'll let it error-out when it doesn't find the domain.
		pass

	# ... or be one of the Subject Alternative Names. The cryptography library handily IDNA-decodes
	# the names for us. We must encode back to ASCII, but wildcard certificates can't pass through
	# IDNA encoding/decoding so we must special-case. See https://github.com/pyca/cryptography/pull/2071.
	def idna_decode_dns_name(dns_name):
		if dns_name.startswith("*."):
			return "*." + idna.encode(dns_name[2:]).decode('ascii')
		return idna.encode(dns_name).decode('ascii')

	try:
		sans = cert.extensions.get_extension_for_oid(OID_SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(DNSName)
		names.update(idna_decode_dns_name(san) for san in sans)
	except ExtensionNotFound:
		pass

	return names, cn

if __name__  == "__main__":
	# Provision certificates.
	provision_certificates_cmdline()
