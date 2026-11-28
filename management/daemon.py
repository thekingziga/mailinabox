#!/usr/local/lib/mailinabox/env/bin/python3
#
# The API can be accessed on the command line, e.g. use `curl` like so:
#    curl --user $(</var/lib/mailinabox/api.key): http://localhost:10222/mail/users

import contextlib
import datetime
import json
import multiprocessing.pool
import os
import os.path
import re
import secrets
import time
from functools import wraps

from expiringdict import ExpiringDict
from flask import Flask, Response, make_response, render_template, request, stream_with_context

import auth
import utils
from mailconfig import (
	add_mail_alias,
	add_mail_user,
	add_remove_mail_user_privilege,
	get_admins,
	get_mail_aliases,
	get_mail_aliases_ex,
	get_mail_domains,
	get_mail_quota,
	get_mail_user_privileges,
	get_mail_users,
	get_mail_users_ex,
	remove_mail_alias,
	remove_mail_user,
	set_mail_password,
	set_mail_quota,
)
from mfa import (
	delete_passkey,
	disable_mfa,
	enable_mfa,
	get_public_mfa_state,
	list_passkeys,
	passkey_login_begin,
	passkey_login_complete,
	passkey_register_begin,
	passkey_register_complete,
	provision_totp,
	validate_totp_secret,
)

env = utils.load_environment()
auth_service = auth.AuthService()

me = __file__
with contextlib.suppress(OSError):
	me = os.readlink(__file__)

csr_country_codes = []
with open(os.path.join(os.path.dirname(me), "csr_country_codes.tsv"), encoding="utf-8") as f:
	for line in f:
		if line.strip() == "" or line.startswith("#"):
			continue
		code, name = line.strip().split("\t")[0:2]
		csr_country_codes.append((code, name))

app = Flask(__name__, template_folder=os.path.abspath(os.path.join(os.path.dirname(me), "templates")))

# Fast in-memory caches (safe under gunicorn -w 1)
_S3_HOSTS_CACHE = None
_STATUS_CACHE = {"ts": 0.0, "checked_at": None, "items": None}
_UPSTREAM_VER_CACHE = {"ts": 0.0, "latest": None}
_DOWNLOAD_TOKENS = ExpiringDict(max_len=32, max_age_seconds=90)

# Static AWS S3 regions fallback so /admin/ loads instantly without importing boto3 on every request
_DEFAULT_S3_REGIONS = [
	"us-east-1", "us-east-2", "us-west-1", "us-west-2",
	"eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "eu-south-1", "eu-south-2",
	"ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2", "ap-south-1",
	"ca-central-1", "sa-east-1", "me-south-1", "af-south-1",
]


def _get_s3_hosts_cached():
	global _S3_HOSTS_CACHE
	if _S3_HOSTS_CACHE is None:
		_S3_HOSTS_CACHE = [(r, f"s3.{r}.amazonaws.com") for r in _DEFAULT_S3_REGIONS]
	return _S3_HOSTS_CACHE


def _get_rp_id_and_origin():
	host = (request.headers.get("X-Forwarded-Host") or request.host or env["PRIMARY_HOSTNAME"]).split(",")[0].strip()
	rp_id = host.split(":")[0]
	scheme = (request.headers.get("X-Forwarded-Proto") or "https").split(",")[0].strip()
	origin = f"{scheme}://{host}"
	return rp_id, origin


def authorized_personnel_only(viewfunc):
	@wraps(viewfunc)
	def newview(*args, **kwargs):
		error = None
		privs = []

		try:
			email, privs = auth_service.authenticate(request, env)
		except ValueError as e:
			if "Authorization" in request.headers:
				log_failed_login(request)
			error = str(e)

		if "admin" in privs:
			request.user_email = email
			request.user_privs = privs
			return viewfunc(*args, **kwargs)

		if not error:
			error = "You are not an administrator."

		status = 401
		headers = {
			'WWW-Authenticate': f'Basic realm="{auth_service.auth_realm}"',
			'X-Reason': error,
		}

		if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
			status = 403
			headers = None

		if request.headers.get('Accept') in {None, "", "*/*"}:
			return Response(error + "\n", status=status, mimetype='text/plain', headers=headers)
		return Response(
			json.dumps({"status": "error", "reason": error}) + "\n",
			status=status,
			mimetype='application/json',
			headers=headers,
		)

	return newview


@app.errorhandler(401)
def unauthorized(error):
	return auth_service.make_unauthorized_response()


def json_response(data, status=200):
	return Response(json.dumps(data, indent=2, sort_keys=True) + '\n', status=status, mimetype='application/json')


###################################
# Control Panel (Real URLs + SPA)
###################################

@app.route('/')
@app.route('/dashboard')
@app.route('/status')
@app.route('/tls')
@app.route('/backups')
@app.route('/users')
@app.route('/aliases')
@app.route('/dns')
@app.route('/dns/custom')
@app.route('/dns/external')
@app.route('/mfa')
@app.route('/web')
@app.route('/sync')
@app.route('/mail-guide')
def index():
	no_users_exist = (len(get_mail_users(env)) == 0)
	no_admins_exist = (len(get_admins(env)) == 0)

	return render_template(
		'index.html',
		hostname=env['PRIMARY_HOSTNAME'],
		storage_root=env['STORAGE_ROOT'],
		no_users_exist=no_users_exist,
		no_admins_exist=no_admins_exist,
		backup_s3_hosts=_get_s3_hosts_cached(),
		csr_country_codes=csr_country_codes,
	)


@app.route('/login', methods=["POST"])
def login():
	try:
		email, privs = auth_service.authenticate(request, env, login_only=True)
	except ValueError as e:
		if "missing-totp-token" in str(e):
			return json_response({"status": "missing-totp-token", "reason": str(e)})
		log_failed_login(request)
		return json_response({"status": "invalid", "reason": str(e)})

	resp = {
		"status": "ok",
		"email": email,
		"privileges": privs,
		"api_key": auth_service.create_session_key(email, env, type='login'),
	}
	app.logger.info("New login session created for %s", email)
	return json_response(resp)


@app.route('/logout', methods=["POST"])
def logout():
	try:
		email, _ = auth_service.authenticate(request, env, logout=True)
		app.logger.info("%s logged out", email)
	except ValueError:
		pass
	return json_response({"status": "ok"})


# MAIL

@app.route('/mail/users')
@authorized_personnel_only
def mail_users():
	if request.args.get("format", "") == "json":
		return json_response(get_mail_users_ex(env, with_archived=True))
	return "".join(x + "\n" for x in get_mail_users(env))


@app.route('/mail/users/add', methods=['POST'])
@authorized_personnel_only
def mail_users_add():
	quota = request.form.get('quota', '0')
	try:
		return add_mail_user(request.form.get('email', ''), request.form.get('password', ''), request.form.get('privileges', ''), quota, env)
	except ValueError as e:
		return (str(e), 400)


@app.route('/mail/users/quota', methods=['GET'])
@authorized_personnel_only
def get_mail_users_quota():
	email = request.values.get('email', '')
	quota = get_mail_quota(email, env)
	if request.values.get('text'):
		return quota
	return json_response({"email": email, "quota": quota})


@app.route('/mail/users/quota', methods=['POST'])
@authorized_personnel_only
def mail_users_quota():
	try:
		return set_mail_quota(request.form.get('email', ''), request.form.get('quota'), env)
	except ValueError as e:
		return (str(e), 400)


@app.route('/mail/users/password', methods=['POST'])
@authorized_personnel_only
def mail_users_password():
	try:
		return set_mail_password(request.form.get('email', ''), request.form.get('password', ''), env)
	except ValueError as e:
		return (str(e), 400)


@app.route('/mail/users/remove', methods=['POST'])
@authorized_personnel_only
def mail_users_remove():
	return remove_mail_user(request.form.get('email', ''), env)


@app.route('/mail/users/privileges')
@authorized_personnel_only
def mail_user_privs():
	privs = get_mail_user_privileges(request.args.get('email', ''), env)
	if isinstance(privs, tuple):
		return privs
	return "\n".join(privs)


@app.route('/mail/users/privileges/add', methods=['POST'])
@authorized_personnel_only
def mail_user_privs_add():
	return add_remove_mail_user_privilege(request.form.get('email', ''), request.form.get('privilege', ''), "add", env)


@app.route('/mail/users/privileges/remove', methods=['POST'])
@authorized_personnel_only
def mail_user_privs_remove():
	return add_remove_mail_user_privilege(request.form.get('email', ''), request.form.get('privilege', ''), "remove", env)


@app.route('/mail/aliases')
@authorized_personnel_only
def mail_aliases():
	if request.args.get("format", "") == "json":
		return json_response(get_mail_aliases_ex(env))
	return "".join(address + "\t" + receivers + "\t" + (senders or "") + "\n" for address, receivers, senders, auto in get_mail_aliases(env))


@app.route('/mail/aliases/add', methods=['POST'])
@authorized_personnel_only
def mail_aliases_add():
	return add_mail_alias(
		request.form.get('address', ''),
		request.form.get('forwards_to', ''),
		request.form.get('permitted_senders', ''),
		env,
		update_if_exists=(request.form.get('update_if_exists', '') == '1'),
	)


@app.route('/mail/aliases/remove', methods=['POST'])
@authorized_personnel_only
def mail_aliases_remove():
	return remove_mail_alias(request.form.get('address', ''), env)


@app.route('/mail/domains')
@authorized_personnel_only
def mail_domains():
	return "".join(x + "\n" for x in get_mail_domains(env))


# DNS

@app.route('/dns/zones')
@authorized_personnel_only
def dns_zones():
	from dns_update import get_dns_zones
	return json_response([z[0] for z in get_dns_zones(env)])


@app.route('/dns/update', methods=['POST'])
@authorized_personnel_only
def dns_update():
	from dns_update import do_dns_update
	try:
		return do_dns_update(env, force=request.form.get('force', '') == '1')
	except Exception as e:
		return (str(e), 500)


@app.route('/dns/secondary-nameserver')
@authorized_personnel_only
def dns_get_secondary_nameserver():
	from dns_update import get_custom_dns_config, get_secondary_dns
	return json_response({"hostnames": get_secondary_dns(get_custom_dns_config(env), mode=None)})


@app.route('/dns/secondary-nameserver', methods=['POST'])
@authorized_personnel_only
def dns_set_secondary_nameserver():
	from dns_update import set_secondary_dns
	try:
		return set_secondary_dns([ns.strip() for ns in re.split(r"[, ]+", request.form.get('hostnames') or "") if ns.strip() != ""], env)
	except ValueError as e:
		return (str(e), 400)


@app.route('/dns/custom')
@authorized_personnel_only
def dns_get_records(qname=None, rtype=None):
	from dns_update import get_custom_dns_config, get_dns_zones
	records = get_custom_dns_config(env, only_real_records=True)
	records = [r for r in records if (not qname or r[0] == qname) and (not rtype or r[1] == rtype)]
	records = [{"qname": r[0], "rtype": r[1], "value": r[2], "sort-order": {}} for r in records]

	zones = utils.sort_domains([z[0] for z in get_dns_zones(env)], env)
	for r in records:
		for z in zones:
			if r["qname"] == z or r["qname"].endswith("." + z):
				r["zone"] = z
				break

	for i, r in enumerate(records):
		r["sort-order"]["created"] = i
	domain_sort_order = utils.sort_domains([r["qname"] for r in records], env)
	for i, r in enumerate(sorted(records, key=lambda r: (
		zones.index(r["zone"]) if r.get("zone") else 0,
		domain_sort_order.index(r["qname"]),
		r["rtype"],
	))):
		r["sort-order"]["qname"] = i

	return json_response(records)


@app.route('/dns/custom/<qname>', methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/dns/custom/<qname>/<rtype>', methods=['GET', 'POST', 'PUT', 'DELETE'])
@authorized_personnel_only
def dns_set_record(qname, rtype="A"):
	from dns_update import do_dns_update, set_custom_dns_record
	try:
		rtype = rtype.upper()
		value = request.stream.read().decode("ascii", "ignore").strip()

		if request.method == "GET":
			return dns_get_records(qname, rtype)

		if request.method in {"POST", "PUT"}:
			if rtype in {"A", "AAAA"} and value == "":
				value = request.environ.get("HTTP_X_FORWARDED_FOR")
			if value == '':
				return ("No value for the record provided.", 400)
			action = "add" if request.method == "POST" else "set"
		elif request.method == "DELETE":
			if value == '':
				value = None
			action = "remove"

		if set_custom_dns_record(qname, rtype, value, action, env):
			return do_dns_update(env) or "Something isn't right."
		return "OK"
	except ValueError as e:
		return (str(e), 400)


@app.route('/dns/dump')
@authorized_personnel_only
def dns_get_dump():
	from dns_update import build_recommended_dns
	return json_response(build_recommended_dns(env))


@app.route('/dns/zonefile/<zone>')
@authorized_personnel_only
def dns_get_zonefile(zone):
	from dns_update import get_cloudflare_zonefile, get_dns_zonefile
	fmt = request.args.get("format", "raw").lower()
	try:
		if fmt == "cloudflare":
			content = get_cloudflare_zonefile(zone, env)
			filename = f"{zone}-cloudflare.txt"
		else:
			content = get_dns_zonefile(zone, env)
			filename = f"{zone}.zone"
	except ValueError as e:
		return (str(e), 400)
	headers = {}
	if request.args.get("download") == "1":
		headers["Content-Disposition"] = f'attachment; filename="{filename}"'
	return Response(content, status=200, mimetype='text/plain', headers=headers)


# SSL / TLS

def _mask_ssl_settings(settings):
	from ssl_certificates import DNS_PROVIDERS
	masked = dict(settings)
	masked_creds = {}
	for prov, pdef in DNS_PROVIDERS.items():
		raw_c = settings.get("credentials", {}).get(prov, {}) or {}
		mc = {}
		for f in pdef.get("fields", []):
			k = f["key"]
			val = str(raw_c.get(k, "") or "")
			if f.get("secret") and val:
				mc[k] = ("••••••••" + val[-4:]) if len(val) > 4 else "••••••••"
			else:
				mc[k] = val
		masked_creds[prov] = mc
	masked["credentials"] = masked_creds

	token = str(settings.get("cloudflare_api_token", "") or "")
	key = str(settings.get("cloudflare_api_key", "") or "")
	masked["has_token"] = bool(token)
	masked["has_key"] = bool(key)
	if token:
		masked["cloudflare_api_token"] = "••••••••" + token[-4:] if len(token) > 4 else "••••••••"
	if key:
		masked["cloudflare_api_key"] = "••••••••" + key[-4:] if len(key) > 4 else "••••••••"
	return masked


@app.route('/ssl/status')
@authorized_personnel_only
def ssl_get_status():
	from ssl_certificates import DNS_PROVIDERS, get_certificates_to_provision, get_ssl_settings
	from web_update import get_web_domains, get_web_domains_info

	provision, cant_provision = get_certificates_to_provision(env, show_valid_certs=False)
	settings = get_ssl_settings(env)

	domains_status = get_web_domains_info(env)
	domains_status = [
		{
			"domain": d["domain"],
			"status": d["ssl_certificate"][0],
			"text": d["ssl_certificate"][1] + (" " + cant_provision[d["domain"]] if d["domain"] in cant_provision else ""),
			"provider": settings.get("domains", {}).get(d["domain"], {}).get("provider") or settings.get("default_provider", "cloudflare"),
		}
		for d in domains_status
	]

	for domain in set(get_web_domains(env, exclude_dns_elsewhere=False)) - set(get_web_domains(env)):
		domains_status.append({
			"domain": domain,
			"status": "not-applicable",
			"text": "The domain's website is hosted elsewhere.",
			"provider": settings.get("domains", {}).get(domain, {}).get("provider") or settings.get("default_provider", "cloudflare"),
		})

	return json_response({
		"can_provision": utils.sort_domains(provision, env),
		"status": domains_status,
		"settings": _mask_ssl_settings(settings),
		"providers": DNS_PROVIDERS,
	})


@app.route('/ssl/settings', methods=['GET', 'POST'])
@authorized_personnel_only
def ssl_settings_api():
	from ssl_certificates import DNS_PROVIDERS, get_ssl_settings, save_ssl_settings
	if request.method == "POST":
		data = request.form.to_dict()
		current = get_ssl_settings(env)

		if "default_provider" in data and data["default_provider"] in DNS_PROVIDERS:
			current["default_provider"] = data["default_provider"]
		if "propagation_seconds" in data:
			try:
				current["propagation_seconds"] = max(10, min(int(data["propagation_seconds"]), 120))
			except ValueError:
				pass
		if "staging" in data:
			current["staging"] = (data["staging"] in {"1", "true", "True"})

		# Legacy direct Cloudflare params
		token = data.get("cloudflare_api_token", "")
		if token and not token.startswith("••••"):
			current["cloudflare_api_token"] = token.strip()
		if "cloudflare_email" in data:
			current["cloudflare_email"] = data["cloudflare_email"].strip()
		key = data.get("cloudflare_api_key", "")
		if key and not key.startswith("••••"):
			current["cloudflare_api_key"] = key.strip()

		if "credentials_json" in data:
			try:
				cred_updates = json.loads(data["credentials_json"])
				if isinstance(cred_updates, dict):
					creds_store = current.setdefault("credentials", {})
					for prov, fields in cred_updates.items():
						if prov not in DNS_PROVIDERS or not isinstance(fields, dict):
							continue
						pstore = creds_store.setdefault(prov, {})
						for k, v in fields.items():
							v_str = str(v or "").strip()
							if v_str and not v_str.startswith("••••"):
								pstore[k] = v_str
						if prov == "cloudflare":
							if pstore.get("api_token"):
								current["cloudflare_api_token"] = pstore["api_token"]
							if "email" in pstore:
								current["cloudflare_email"] = pstore["email"]
							if pstore.get("api_key"):
								current["cloudflare_api_key"] = pstore["api_key"]
			except Exception:
				pass

		if "domains_json" in data:
			try:
				domains_map = json.loads(data["domains_json"])
				if isinstance(domains_map, dict):
					current["domains"] = domains_map
			except Exception:
				pass

		save_ssl_settings(current, env)
		return json_response({"status": "ok", "message": "TLS settings successfully saved."})

	return json_response(_mask_ssl_settings(get_ssl_settings(env)))


@app.route('/ssl/test-provider', methods=['POST'])
@authorized_personnel_only
def ssl_test_provider():
	from ssl_certificates import test_provider_credentials
	provider = request.form.get("provider", "cloudflare")
	return json_response(test_provider_credentials(provider, env))


@app.route('/ssl/csr/<domain>', methods=['POST'])
@authorized_personnel_only
def ssl_get_csr(domain):
	from ssl_certificates import create_csr
	ssl_private_key = os.path.join(env["STORAGE_ROOT"], 'ssl', 'ssl_private_key.pem')
	return create_csr(domain, ssl_private_key, request.form.get('countrycode', ''), env)


@app.route('/ssl/install', methods=['POST'])
@authorized_personnel_only
def ssl_install_cert():
	from ssl_certificates import install_cert
	from web_update import get_web_domains
	domain = request.form.get('domain')
	ssl_cert = request.form.get('cert')
	ssl_chain = request.form.get('chain')
	if domain not in get_web_domains(env):
		return "Invalid domain name."
	return install_cert(domain, ssl_cert, ssl_chain, env)


@app.route('/ssl/provision', methods=['POST'])
@authorized_personnel_only
def ssl_provision_certs():
	from ssl_certificates import provision_certificates, start_provision_job
	single_domain = (request.form.get("domain") or "").strip()
	limit_domains = [single_domain] if single_domain else None
	staging = request.form.get("staging") in {"1", "true"}
	force = request.form.get("force") in {"1", "true"}

	if request.form.get("async") == "1":
		job = start_provision_job(env, limit_domains=limit_domains, staging=staging, force=force)
		return json_response(job)

	requests_list = provision_certificates(env, limit_domains=limit_domains, staging=staging, force=force)
	return json_response({"requests": requests_list})


@app.route('/ssl/provision/status/<job_id>', methods=['GET'])
@authorized_personnel_only
def ssl_provision_status(job_id):
	from ssl_certificates import get_provision_job
	job = get_provision_job(job_id)
	if not job:
		return ("Provisioning job not found.", 404)
	return json_response(job)


# MULTI-FACTOR AUTH & PASSKEYS (WebAuthn)

@app.route('/mfa/status', methods=['POST'])
@authorized_personnel_only
def mfa_get_status():
	email = request.form.get('user', request.user_email)
	try:
		resp = {
			"enabled_mfa": get_public_mfa_state(email, env),
			"passkeys": list_passkeys(email, env),
		}
		if email == request.user_email:
			resp.update({"new_mfa": {"totp": provision_totp(email, env)}})
	except ValueError as e:
		return (str(e), 400)
	return json_response(resp)


@app.route('/mfa/totp/enable', methods=['POST'])
@authorized_personnel_only
def totp_post_enable():
	secret = request.form.get('secret')
	token = request.form.get('token')
	label = request.form.get('label')
	if not isinstance(token, str):
		return ("Bad Input", 400)
	try:
		validate_totp_secret(secret)
		enable_mfa(request.user_email, "totp", secret, token, label, env)
	except ValueError as e:
		return (str(e), 400)
	return "OK"


@app.route('/mfa/disable', methods=['POST'])
@authorized_personnel_only
def totp_post_disable():
	email = request.form.get('user', request.user_email)
	try:
		result = disable_mfa(email, request.form.get('mfa-id') or None, env)
	except ValueError as e:
		return (str(e), 400)
	if result:
		return "OK"
	return ("Invalid user or MFA id.", 400)


@app.route('/mfa/passkey/list', methods=['GET'])
@authorized_personnel_only
def mfa_passkey_list():
	try:
		return json_response(list_passkeys(request.user_email, env))
	except Exception as e:
		return (str(e), 400)


@app.route('/mfa/passkey/delete', methods=['POST'])
@authorized_personnel_only
def mfa_passkey_delete():
	pk_id = request.form.get('id')
	if not pk_id:
		return ("Missing passkey id.", 400)
	try:
		if delete_passkey(request.user_email, pk_id, env):
			return "OK"
		return ("Passkey not found.", 404)
	except Exception as e:
		return (str(e), 400)


@app.route('/mfa/passkey/register/begin', methods=['POST'])
@authorized_personnel_only
def mfa_passkey_register_begin():
	rp_id, _ = _get_rp_id_and_origin()
	try:
		return json_response(passkey_register_begin(request.user_email, rp_id, env))
	except Exception as e:
		return (str(e), 400)


@app.route('/mfa/passkey/register/complete', methods=['POST'])
@authorized_personnel_only
def mfa_passkey_register_complete():
	_, origin = _get_rp_id_and_origin()
	try:
		res = passkey_register_complete(
			request.user_email,
			request.form.get('challenge_id', ''),
			request.form.get('credential', ''),
			request.form.get('label', 'Passkey'),
			origin,
			env,
		)
		return json_response(res)
	except Exception as e:
		return (str(e), 400)


@app.route('/mfa/passkey/login/begin', methods=['POST'])
def mfa_passkey_login_begin():
	rp_id, _ = _get_rp_id_and_origin()
	try:
		return json_response(passkey_login_begin(request.form.get('email', ''), rp_id, env))
	except Exception as e:
		return (str(e), 400)


@app.route('/mfa/passkey/login/complete', methods=['POST'])
def mfa_passkey_login_complete():
	_, origin = _get_rp_id_and_origin()
	try:
		email = passkey_login_complete(
			request.form.get('challenge_id', ''),
			request.form.get('credential', ''),
			origin,
			env,
		)
		privs = get_mail_user_privileges(email, env)
		if isinstance(privs, tuple) or "admin" not in privs:
			return json_response({"status": "invalid", "reason": "You are not an administrator on this system."})
		api_key = auth_service.create_session_key(email, env, type='login')
		app.logger.info("New passkey login session created for %s", email)
		return json_response({
			"status": "ok",
			"email": email,
			"privileges": privs,
			"api_key": api_key,
		})
	except Exception as e:
		log_failed_login(request)
		return json_response({"status": "invalid", "reason": str(e)})


# WEB

@app.route('/web/domains')
@authorized_personnel_only
def web_get_domains():
	from web_update import get_web_domains_info
	return json_response(get_web_domains_info(env))


@app.route('/web/update', methods=['POST'])
@authorized_personnel_only
def web_update():
	from web_update import do_web_update
	return do_web_update(env)


# SYSTEM & DASHBOARD

@app.route('/system/dashboard', methods=['GET'])
@authorized_personnel_only
def system_dashboard():
	import psutil
	from backup import get_backup_config, get_backup_job_status
	from ssl_certificates import get_ssl_certificates
	from status_checks import get_fork_version_info, get_latest_miab_version

	# System metrics (fast, <20ms)
	vm = psutil.virtual_memory()
	du = psutil.disk_usage(env['STORAGE_ROOT'])
	cpu_pct = psutil.cpu_percent(interval=0.05)
	load1, load5, load15 = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
	uptime_sec = int(time.time() - psutil.boot_time())

	# Postfix mail queue count (fast directory count, no subprocess hang)
	queue_count = 0
	for qdir in ("active", "deferred", "hold", "incoming"):
		p = os.path.join("/var/spool/postfix", qdir)
		if os.path.isdir(p):
			for _, _, files in os.walk(p):
				queue_count += len(files)

	# Core service states
	svc_states = {}
	for svc in ("postfix", "dovecot", "nginx", "radicale", "fail2ban"):
		code, _ = utils.shell("check_output", ["systemctl", "is-active", svc], capture_stderr=True, trap=True)
		svc_states[svc] = (code == 0)

	# Mail stats
	users_count = len(get_mail_users(env))
	aliases_count = len(get_mail_aliases(env))
	domains_count = len(get_mail_domains(env))

	# Soonest expiring TLS certificate
	soonest_cert = None
	try:
		now = datetime.datetime.utcnow()
		for dom, cinfo in get_ssl_certificates(env).items():
			cobj = cinfo["certificate_object"]
			exp = cobj.not_valid_after_utc.replace(tzinfo=None) if hasattr(cobj, "not_valid_after_utc") else cobj.not_valid_after
			days = (exp - now).days
			if soonest_cert is None or days < soonest_cert["days_left"]:
				soonest_cert = {"domain": dom, "days_left": days, "expires": exp.strftime("%Y-%m-%d")}
	except Exception:
		pass

	# Mail traffic stats (last 24h, fast bounded tail scan of /var/log/mail.log)
	mail_traffic = {"sent_24h": 0, "received_24h": 0, "rejected_24h": 0}
	try:
		mail_log = "/var/log/mail.log"
		if os.path.isfile(mail_log):
			cutoff = datetime.datetime.now() - datetime.timedelta(hours=24)
			now_year = cutoff.year
			months = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
			max_bytes = 6 * 1024 * 1024
			with open(mail_log, "rb") as f:
				f.seek(0, os.SEEK_END)
				size = f.tell()
				f.seek(max(0, size - max_bytes))
				if size > max_bytes:
					f.readline()  # skip partial first line
				for raw_line in f:
					line = raw_line.decode("utf-8", "ignore")
					parts = line.split(None, 3)
					if len(parts) < 4:
						continue
					mon = months.get(parts[0])
					if not mon:
						continue
					try:
						day = int(parts[1])
						hh, mm, ss = (int(x) for x in parts[2].split(":"))
						ts = datetime.datetime(now_year, mon, day, hh, mm, ss)
						if ts > datetime.datetime.now() + datetime.timedelta(days=2):
							ts = ts.replace(year=now_year - 1)
						if ts < cutoff:
							continue
					except Exception:
						continue
					if "postfix/smtp[" in line and "status=sent" in line:
						mail_traffic["sent_24h"] += 1
					elif "dovecot: lmtp(" in line and "Saved mail to" in line:
						mail_traffic["received_24h"] += 1
					elif "NOQUEUE: reject:" in line or "Saved mail to Spam" in line:
						mail_traffic["rejected_24h"] += 1
	except Exception:
		pass

	# Cached upstream version check (at most once every 6 hours)
	settings = utils.load_settings(env)
	fork_info = get_fork_version_info(env)
	latest_upstream = _UPSTREAM_VER_CACHE["latest"]
	if not settings.get("privacy", True) and (time.time() - _UPSTREAM_VER_CACHE["ts"] > 21600 or latest_upstream is None):
		latest_upstream = get_latest_miab_version()
		_UPSTREAM_VER_CACHE["latest"] = latest_upstream
		_UPSTREAM_VER_CACHE["ts"] = time.time()

	# Backup summary
	bcfg = get_backup_config(env, for_ui=True)
	enabled_targets = [
		{"id": t["id"], "name": t.get("name", t["type"]), "type": t["type"]}
		for t in bcfg.get("targets", [])
		if t.get("enabled", True) and t.get("type") != "off"
	]

	# Default DNS/ACME provider short label for dynamic UI hints
	from ssl_certificates import DNS_PROVIDERS, get_ssl_settings
	ssl_cfg = get_ssl_settings(env)
	def_prov = ssl_cfg.get("default_provider", "cloudflare")
	def_prov_label = _short_provider_name(def_prov, DNS_PROVIDERS)

	return json_response({
		"hostname": env["PRIMARY_HOSTNAME"],
		"cpu_percent": round(cpu_pct, 1),
		"load": [round(load1, 2), round(load5, 2), round(load15, 2)],
		"memory": {
			"percent": round(vm.percent, 1),
			"used_gb": round(vm.used / (1024 ** 3), 2),
			"total_gb": round(vm.total / (1024 ** 3), 2),
		},
		"disk": {
			"percent": round(du.percent, 1),
			"free_gb": round(du.free / (1024 ** 3), 2),
			"total_gb": round(du.total / (1024 ** 3), 2),
		},
		"uptime_seconds": uptime_sec,
		"mail_queue": queue_count,
		"mail_traffic": mail_traffic,
		"services": svc_states,
		"counts": {"users": users_count, "aliases": aliases_count, "domains": domains_count},
		"soonest_cert": soonest_cert,
		"version": {
			"base": fork_info["base_version"],
			"commit": fork_info["commit"],
			"latest_upstream": latest_upstream,
			"update_available": bool(latest_upstream and fork_info["base_version"] != latest_upstream),
			"fork_repo": fork_info["fork_repo"],
			"privacy_disabled": bool(settings.get("privacy", True)),
		},
		"backups": {
			"targets": enabled_targets,
			"job": get_backup_job_status(),
		},
		"flags": {
			"external_dns_mode": bool(settings.get("external_dns_mode", False)),
			"external_dnssec_mode": bool(settings.get("external_dnssec_mode", False)),
			"default_dns_provider": def_prov,
			"default_dns_provider_label": def_prov_label,
		},
	})


def _short_provider_name(prov_key, providers_map):
	if prov_key in {"http", "manual"}:
		return ""
	p = providers_map.get(prov_key, {})
	lbl = p.get("label", prov_key)
	# Strip trailing parenthetical like "(DNS-01)"
	lbl = re.sub(r"\s*\([^)]*\)\s*$", "", lbl).strip()
	lbl = lbl.replace(" DNS API", "").replace(" DNS", "")
	return lbl


@app.route('/system/settings', methods=['GET', 'POST'])
@authorized_personnel_only
def system_settings_api():
	from ssl_certificates import DNS_PROVIDERS, get_ssl_settings
	config = utils.load_settings(env)
	if request.method == "POST":
		if "external_dns_mode" in request.form:
			config["external_dns_mode"] = (request.form.get("external_dns_mode") in {"1", "true", "True"})
		if "external_dnssec_mode" in request.form:
			config["external_dnssec_mode"] = (request.form.get("external_dnssec_mode") in {"1", "true", "True"})
		utils.write_settings(config, env)
		_STATUS_CACHE["items"] = None
		return json_response({"status": "ok"})
	ssl_cfg = get_ssl_settings(env)
	def_prov = ssl_cfg.get("default_provider", "cloudflare")
	return json_response({
		"external_dns_mode": bool(config.get("external_dns_mode", False)),
		"external_dnssec_mode": bool(config.get("external_dnssec_mode", False)),
		"default_dns_provider": def_prov,
		"default_dns_provider_label": _short_provider_name(def_prov, DNS_PROVIDERS),
	})


# IN-ADMIN WEB UPDATER (Quick UI/Code Update + Full System Upgrade)

def _miab_repo_dir():
	return os.path.dirname(os.path.dirname(os.path.abspath(me)))


@app.route('/system/fork-update/check', methods=['GET'])
@authorized_personnel_only
def system_fork_update_check():
	from status_checks import get_fork_version_info, get_latest_miab_version
	repo_dir = _miab_repo_dir()
	try:
		utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "fetch", "--tags", "--force", "origin", "+refs/heads/main:refs/remotes/origin/main"], capture_stderr=True, trap=True)
		local_sha = utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "rev-parse", "--short", "HEAD"]).strip()
		remote_sha = utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "rev-parse", "--short", "origin/main"]).strip()
		behind_raw = utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "log", "--oneline", "HEAD..origin/main"]).strip()
		commits = [ln for ln in behind_raw.splitlines() if ln.strip()] if behind_raw else []
		changed_raw = utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "diff", "--name-only", "HEAD..origin/main"]).strip()
		changed_files = [ln for ln in changed_raw.splitlines() if ln.strip()] if changed_raw else []
		needs_full = any(f.startswith(("setup/", "conf/")) for f in changed_files)
		fork_info = get_fork_version_info(env)
		latest_official = get_latest_miab_version()
		return json_response({
			"local_sha": local_sha,
			"remote_sha": remote_sha,
			"commits_behind": len(commits),
			"commits": commits[:20],
			"changed_files": changed_files[:40],
			"needs_full_upgrade": needs_full,
			"base_version": fork_info["base_version"],
			"latest_official": latest_official,
		})
	except Exception as e:
		return json_response({"error": str(e)}, status=500)


@app.route('/system/fork-update/apply', methods=['POST'])
@authorized_personnel_only
def system_fork_update_apply():
	import subprocess
	mode = request.form.get("mode", "quick")
	if mode not in {"quick", "full"}:
		return ("Invalid update mode.", 400)
	repo_dir = _miab_repo_dir()
	log_file = "/var/log/mailinabox-web-upgrade.log"

	try:
		if mode == "quick":
			# Fetch and fast-forward/reset to origin/main, then trigger a 1-second delayed daemon restart
			utils.shell("check_call", ["/usr/bin/git", "-C", repo_dir, "fetch", "--tags", "--force", "origin", "+refs/heads/main:refs/remotes/origin/main"])
			utils.shell("check_call", ["/usr/bin/git", "-C", repo_dir, "checkout", "-f", "-B", "main", "origin/main"])
			new_sha = utils.shell("check_output", ["/usr/bin/git", "-C", repo_dir, "rev-parse", "--short", "HEAD"]).strip()
			subprocess.Popen(
				["/usr/bin/systemd-run", "--unit=miab-quick-restart-" + secrets.token_hex(4), "/bin/bash", "-c", "sleep 1 && systemctl restart mailinabox"],
				stdout=subprocess.DEVNULL,
				stderr=subprocess.DEVNULL,
			)
			return json_response({
				"status": "restarting",
				"mode": "quick",
				"new_sha": new_sha,
				"message": f"Updated to {new_sha}. Restarting control panel...",
			})
		else:
			# Full system upgrade via detached systemd transient unit so restarting mailinabox doesn't kill it
			code, _ = utils.shell("check_output", ["systemctl", "is-active", "miab-web-upgrade.service"], capture_stderr=True, trap=True)
			if code == 0:
				return json_response({"status": "running", "mode": "full", "message": "A full system upgrade is already running."})
			utils.shell("check_output", ["systemctl", "reset-failed", "miab-web-upgrade.service"], capture_stderr=True, trap=True)
			script = (
				f"exec > {log_file} 2>&1; "
				f"echo '=== Mail-in-a-Box Full Upgrade started at '$(date)' ==='; "
				f"cd {repo_dir} && git fetch --tags --force origin +refs/heads/main:refs/remotes/origin/main && "
				f"git checkout -f -B main origin/main && NONINTERACTIVE=1 setup/start.sh; "
				f"rc=$?; echo '=== Upgrade finished with exit code '$rc' at '$(date)' ==='; exit $rc"
			)
			subprocess.Popen(
				["/usr/bin/systemd-run", "--unit=miab-web-upgrade", "/bin/bash", "-c", script],
				stdout=subprocess.DEVNULL,
				stderr=subprocess.DEVNULL,
			)
			return json_response({
				"status": "running",
				"mode": "full",
				"message": "Full system upgrade started in background.",
			})
	except Exception as e:
		return (str(e), 500)


@app.route('/system/fork-update/status', methods=['GET'])
@authorized_personnel_only
def system_fork_update_status():
	log_file = "/var/log/mailinabox-web-upgrade.log"
	code, state = utils.shell("check_output", ["systemctl", "is-active", "miab-web-upgrade.service"], capture_stderr=True, trap=True)
	state = (state or "inactive").strip()
	log_text = ""
	if os.path.exists(log_file):
		try:
			with open(log_file, "rb") as f:
				f.seek(0, os.SEEK_END)
				sz = f.tell()
				f.seek(max(0, sz - 32768))
				log_text = f.read().decode("utf-8", "replace")
		except Exception:
			pass
	return json_response({
		"running": (code == 0 or state == "activating"),
		"state": state,
		"log": log_text,
	})


# RADICALE (CalDAV / CardDAV auto-init & VCF/ICS import)

def _chown_radicale(path):
	import pwd
	try:
		pw = pwd.getpwnam("radicale")
		os.chown(path, pw.pw_uid, pw.pw_gid)
	except Exception:
		pass


def _ensure_radicale_user_collections(email, env):
	base = os.path.join(env["STORAGE_ROOT"], "radicale", "collections", "collection-root")
	u_root = os.path.join(base, email)
	contacts_dir = os.path.join(u_root, "contacts")
	calendar_dir = os.path.join(u_root, "calendar")

	os.makedirs(contacts_dir, exist_ok=True)
	os.makedirs(calendar_dir, exist_ok=True)

	c_props = os.path.join(contacts_dir, ".Radicale.props")
	if not os.path.exists(c_props):
		with open(c_props, "w", encoding="utf-8") as f:
			json.dump({"D:displayname": "Contacts", "tag": "VADDRESSBOOK"}, f)
			f.write("\n")

	cal_props = os.path.join(calendar_dir, ".Radicale.props")
	if not os.path.exists(cal_props):
		with open(cal_props, "w", encoding="utf-8") as f:
			json.dump({"C:supported-calendar-component-set": "VEVENT,VJOURNAL,VTODO", "D:displayname": "Calendar", "tag": "VCALENDAR"}, f)
			f.write("\n")

	for root_dir in (base, u_root, contacts_dir, calendar_dir):
		_chown_radicale(root_dir)
		with contextlib.suppress(OSError):
			os.chmod(root_dir, 0o750)
	for prop_f in (c_props, cal_props):
		_chown_radicale(prop_f)
		with contextlib.suppress(OSError):
			os.chmod(prop_f, 0o640)

	return contacts_dir, calendar_dir


@app.route('/radicale/init', methods=['POST'])
@authorized_personnel_only
def radicale_init_collections():
	target_email = (request.form.get("email") or request.user_email or "").strip()
	if not target_email or "@" not in target_email or any(c in target_email for c in ("/", "\\", "..")):
		return ("Invalid email address.", 400)
	try:
		_ensure_radicale_user_collections(target_email, env)
		return json_response({
			"status": "ok",
			"email": target_email,
			"contacts_url": f"https://{env['PRIMARY_HOSTNAME']}/radicale/{target_email}/contacts/",
			"calendar_url": f"https://{env['PRIMARY_HOSTNAME']}/radicale/{target_email}/calendar/",
		})
	except Exception as e:
		return (str(e), 500)


@app.route('/radicale/import', methods=['POST'])
@authorized_personnel_only
def radicale_import_file():
	import shutil
	import uuid as _uuid
	target_email = (request.form.get("email") or request.user_email or "").strip()
	if not target_email or "@" not in target_email or any(c in target_email for c in ("/", "\\", "..")):
		return ("Invalid email address.", 400)
	upload = request.files.get("file")
	if not upload:
		return ("Please select a .vcf (Contacts) or .ics (Calendar) file.", 400)

	raw_text = upload.read().decode("utf-8", "replace").replace("\r\n", "\n")
	fname = (upload.filename or "").lower()
	contacts_dir, calendar_dir = _ensure_radicale_user_collections(target_email, env)

	imported = 0
	kind = "contacts"
	target_dir = contacts_dir
	if "BEGIN:VCARD" in raw_text or fname.endswith(".vcf"):
		kind = "contacts"
		target_dir = contacts_dir
		cards = re.findall(r"BEGIN:VCARD[\s\S]*?END:VCARD", raw_text)
		for card in cards:
			m = re.search(r"^UID(?:;[^:]*)?:(.+)$", card, re.MULTILINE | re.IGNORECASE)
			uid = re.sub(r"[^a-zA-Z0-9._@-]", "_", m.group(1).strip())[:120] if m else _uuid.uuid4().hex
			if not m:
				card = card.replace("END:VCARD", f"UID:{uid}\nEND:VCARD", 1)
			out_path = os.path.join(contacts_dir, f"{uid}.vcf")
			with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
				f.write(card.strip() + "\n")
			_chown_radicale(out_path)
			with contextlib.suppress(OSError):
				os.chmod(out_path, 0o640)
			imported += 1
	elif "BEGIN:VCALENDAR" in raw_text or fname.endswith(".ics"):
		kind = "calendar"
		target_dir = calendar_dir
		events = re.findall(r"BEGIN:VEVENT[\s\S]*?END:VEVENT", raw_text)
		if events:
			for ev in events:
				m = re.search(r"^UID(?:;[^:]*)?:(.+)$", ev, re.MULTILINE | re.IGNORECASE)
				uid = re.sub(r"[^a-zA-Z0-9._@-]", "_", m.group(1).strip())[:120] if m else _uuid.uuid4().hex
				if not m:
					ev = ev.replace("END:VEVENT", f"UID:{uid}\nEND:VEVENT", 1)
				ics = f"BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Mail-in-a-Box//Radicale Import//EN\n{ev.strip()}\nEND:VCALENDAR\n"
				out_path = os.path.join(calendar_dir, f"{uid}.ics")
				with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
					f.write(ics)
				_chown_radicale(out_path)
				with contextlib.suppress(OSError):
					os.chmod(out_path, 0o640)
				imported += 1
		else:
			uid = _uuid.uuid4().hex
			out_path = os.path.join(calendar_dir, f"{uid}.ics")
			with open(out_path, "w", encoding="utf-8", newline="\r\n") as f:
				f.write(raw_text.strip() + "\n")
			_chown_radicale(out_path)
			with contextlib.suppress(OSError):
				os.chmod(out_path, 0o640)
			imported = 1
	else:
		return ("Unrecognized file format. Upload a .vcf (vCard contacts) or .ics (iCalendar) file.", 400)

	# Clear Radicale's per-collection cache so clients see imported entries immediately
	shutil.rmtree(os.path.join(target_dir, ".Radicale.cache"), ignore_errors=True)

	return json_response({
		"status": "ok",
		"kind": kind,
		"imported": imported,
		"email": target_email,
	})


@app.route('/system/version', methods=["GET"])
@authorized_personnel_only
def system_version():
	from status_checks import what_version_is_this
	try:
		return what_version_is_this(env)
	except Exception as e:
		return (str(e), 500)


@app.route('/system/latest-upstream-version', methods=["POST"])
@authorized_personnel_only
def system_latest_upstream_version():
	from status_checks import get_latest_miab_version
	try:
		return get_latest_miab_version() or "Unknown"
	except Exception as e:
		return (str(e), 500)


@app.route('/system/status', methods=["POST"])
@authorized_personnel_only
def system_status():
	from status_checks import run_checks

	force_fresh = request.args.get("fresh") == "1"
	want_meta = request.args.get("meta") == "1"
	cache_age = time.time() - _STATUS_CACHE["ts"]

	if not force_fresh and _STATUS_CACHE["items"] is not None and cache_age < 600:
		if want_meta:
			return json_response({
				"items": _STATUS_CACHE["items"],
				"cached": True,
				"checked_at": _STATUS_CACHE["checked_at"],
			})
		return json_response(_STATUS_CACHE["items"])

	class WebOutput:
		def __init__(self):
			self.items = []
		def add_heading(self, heading):
			self.items.append({"type": "heading", "text": heading, "extra": []})
		def print_ok(self, message):
			self.items.append({"type": "ok", "text": message, "extra": []})
		def print_error(self, message):
			self.items.append({"type": "error", "text": message, "extra": []})
		def print_warning(self, message):
			self.items.append({"type": "warning", "text": message, "extra": []})
		def print_line(self, message, monospace=False):
			self.items[-1]["extra"].append({"text": message, "monospace": monospace})

	output = WebOutput()
	with multiprocessing.pool.Pool(processes=5) as pool:
		run_checks(False, env, output, pool)
		pool.close()
		pool.join()

	checked_at = time.strftime("%Y-%m-%d %H:%M:%S")
	_STATUS_CACHE["items"] = output.items
	_STATUS_CACHE["ts"] = time.time()
	_STATUS_CACHE["checked_at"] = checked_at

	if want_meta:
		return json_response({"items": output.items, "cached": False, "checked_at": checked_at})
	return json_response(output.items)


@app.route('/system/updates')
@authorized_personnel_only
def show_updates():
	from status_checks import list_apt_updates
	return "".join("{} ({})\n".format(p["package"], p["version"]) for p in list_apt_updates())


@app.route('/system/update-packages', methods=["POST"])
@authorized_personnel_only
def do_updates():
	utils.shell("check_call", ["/usr/bin/apt-get", "-qq", "update"])
	return utils.shell("check_output", ["/usr/bin/apt-get", "-y", "upgrade"], env={"DEBIAN_FRONTEND": "noninteractive"})


@app.route('/system/reboot', methods=["GET"])
@authorized_personnel_only
def needs_reboot():
	from status_checks import is_reboot_needed_due_to_package_installation
	return json_response(bool(is_reboot_needed_due_to_package_installation()))


@app.route('/system/reboot', methods=["POST"])
@authorized_personnel_only
def do_reboot():
	from status_checks import is_reboot_needed_due_to_package_installation
	if is_reboot_needed_due_to_package_installation():
		return utils.shell("check_output", ["/sbin/shutdown", "-r", "now"], capture_stderr=True)
	return "No reboot is required, so it is not allowed."


# BACKUPS (Multi-Target, SMB, Run Now, Streaming Downloads)

@app.route('/system/backup/status')
@authorized_personnel_only
def backup_status_api():
	from backup import backup_status
	try:
		return json_response(backup_status(env))
	except Exception as e:
		return json_response({"error": str(e)})


@app.route('/system/backup/config', methods=["GET"])
@authorized_personnel_only
def backup_get_custom():
	from backup import get_backup_config
	return json_response(get_backup_config(env, for_ui=True))


@app.route('/system/backup/config', methods=["POST"])
@authorized_personnel_only
def backup_set_custom_api():
	from backup import backup_set_custom
	return json_response(backup_set_custom(
		env,
		request.form.get('target', ''),
		request.form.get('target_user', ''),
		request.form.get('target_pass', ''),
		request.form.get('min_age', ''),
	))


@app.route('/system/backup/targets', methods=["POST"])
@authorized_personnel_only
def backup_set_targets_api():
	from backup import backup_set_targets
	try:
		targets = json.loads(request.form.get('targets_json', '[]'))
		if not isinstance(targets, list):
			return ("Invalid targets list.", 400)
	except Exception as e:
		return (f"Invalid JSON: {e}", 400)
	res = backup_set_targets(env, targets)
	if res == "OK":
		return json_response({"status": "ok"})
	return (res, 400)


@app.route('/system/backup/run', methods=["POST"])
@authorized_personnel_only
def backup_run_now():
	from backup import start_backup_job
	full = request.form.get("full") in {"1", "true"}
	return json_response(start_backup_job(full_backup=full))


@app.route('/system/backup/run/status', methods=["GET"])
@authorized_personnel_only
def backup_run_status():
	from backup import get_backup_job_status
	return json_response(get_backup_job_status())


@app.route('/system/backup/download-token', methods=["POST"])
@authorized_personnel_only
def backup_create_download_token():
	mode = request.form.get("mode", "encrypted")
	if mode not in {"encrypted", "live", "key"}:
		return ("Invalid download mode.", 400)
	token = secrets.token_urlsafe(32)
	_DOWNLOAD_TOKENS[token] = {
		"mode": mode,
		"target_id": request.form.get("target_id") or None,
		"include_key": request.form.get("include_key") in {"1", "true"},
		"email": request.user_email,
	}
	return json_response({"url": f"/admin/system/backup/download/{token}"})


@app.route('/system/backup/download/<token>', methods=["GET"])
def backup_stream_download(token):
	from backup import stream_encrypted_backup_tar, stream_live_data_targz
	info = _DOWNLOAD_TOKENS.pop(token, None)
	if not info:
		return Response("Download link expired or already used. Please generate a new download from Backups.", status=403, mimetype="text/plain")

	stamp = time.strftime("%Y%m%d-%H%M")
	host = env["PRIMARY_HOSTNAME"]

	if info["mode"] == "key":
		key_path = os.path.join(env["STORAGE_ROOT"], "backup", "secret_key.txt")
		if not os.path.exists(key_path):
			return Response("secret_key.txt not found.", status=404, mimetype="text/plain")
		with open(key_path, "rb") as f:
			data = f.read()
		return Response(
			data,
			mimetype="text/plain",
			headers={"Content-Disposition": f'attachment; filename="{host}-secret_key.txt"'},
		)

	if info["mode"] == "live":
		return Response(
			stream_with_context(stream_live_data_targz(env)),
			mimetype="application/x-tar",
			headers={"Content-Disposition": f'attachment; filename="{host}-live-data-{stamp}.tar"'},
		)

	try:
		gen = stream_encrypted_backup_tar(env, target_id=info["target_id"], include_key=info["include_key"])
		return Response(
			stream_with_context(gen),
			mimetype="application/x-tar",
			headers={"Content-Disposition": f'attachment; filename="{host}-encrypted-backup-{stamp}.tar"'},
		)
	except Exception as e:
		return Response(str(e), status=400, mimetype="text/plain")


@app.route('/system/privacy', methods=["GET"])
@authorized_personnel_only
def privacy_status_get():
	config = utils.load_settings(env)
	return json_response(config.get("privacy", True))


@app.route('/system/privacy', methods=["POST"])
@authorized_personnel_only
def privacy_status_set():
	config = utils.load_settings(env)
	config["privacy"] = (request.form.get('value') == "private")
	utils.write_settings(config, env)
	_STATUS_CACHE["items"] = None
	_UPSTREAM_VER_CACHE["ts"] = 0.0
	return "OK"


def log_failed_login(request):
	ip = request.headers.getlist("X-Forwarded-For")[0] if request.headers.getlist("X-Forwarded-For") else request.remote_addr
	app.logger.warning("Mail-in-a-Box Management Daemon: Failed login attempt from ip %s - timestamp %s", ip, time.time())


if __name__ == '__main__':
	if "DEBUG" in os.environ:
		app.debug = True
	if not app.debug:
		app.logger.addHandler(utils.create_syslog_handler())
	app.run(port=10222)
