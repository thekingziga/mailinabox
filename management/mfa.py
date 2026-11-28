import base64
import datetime
import hmac
import io
import json
import os
import secrets

import pyotp
import qrcode
from expiringdict import ExpiringDict

from mailconfig import open_database

# Short-lived in-memory challenge storage for WebAuthn ceremonies (5 minutes)
_WEBAUTHN_CHALLENGES = ExpiringDict(max_len=128, max_age_seconds=300)


def _b64url_encode(data: bytes) -> str:
	return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
	pad = "=" * (-len(val) % 4)
	return base64.urlsafe_b64decode(val + pad)


def _ensure_webauthn_table(conn, c):
	c.execute(
		"""
		CREATE TABLE IF NOT EXISTS webauthn_credentials (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			credential_id TEXT NOT NULL UNIQUE,
			public_key TEXT NOT NULL,
			sign_count INTEGER NOT NULL DEFAULT 0,
			label TEXT,
			created_at TEXT NOT NULL
		)
		"""
	)
	conn.commit()


def get_user_id(email, c):
	c.execute('SELECT id FROM users WHERE email=?', (email,))
	r = c.fetchone()
	if not r:
		raise ValueError("User does not exist.")
	return r[0]


def get_mfa_state(email, env):
	c = open_database(env)
	c.execute('SELECT id, type, secret, mru_token, label FROM mfa WHERE user_id=?', (get_user_id(email, c),))
	return [
		{"id": r[0], "type": r[1], "secret": r[2], "mru_token": r[3], "label": r[4]}
		for r in c.fetchall()
	]


def get_public_mfa_state(email, env):
	mfa_state = get_mfa_state(email, env)
	return [
		{"id": s["id"], "type": s["type"], "label": s["label"]}
		for s in mfa_state
	]


def get_hash_mfa_state(email, env):
	mfa_state = get_mfa_state(email, env)
	return [
		{"id": s["id"], "type": s["type"], "secret": s["secret"]}
		for s in mfa_state
	]


def enable_mfa(email, type, secret, token, label, env):
	if type == "totp":
		validate_totp_secret(secret)
		totp = pyotp.TOTP(secret)
		if not totp.verify(token, valid_window=1):
			raise ValueError("Invalid token.")
	else:
		raise ValueError("Invalid MFA type.")

	conn, c = open_database(env, with_connection=True)
	c.execute('INSERT INTO mfa (user_id, type, secret, label) VALUES (?, ?, ?, ?)', (get_user_id(email, c), type, secret, label))
	conn.commit()


def set_mru_token(email, mfa_id, token, env):
	conn, c = open_database(env, with_connection=True)
	c.execute('UPDATE mfa SET mru_token=? WHERE user_id=? AND id=?', (token, get_user_id(email, c), mfa_id))
	conn.commit()


def disable_mfa(email, mfa_id, env):
	conn, c = open_database(env, with_connection=True)
	if mfa_id is None:
		c.execute('DELETE FROM mfa WHERE user_id=?', (get_user_id(email, c),))
	else:
		c.execute('DELETE FROM mfa WHERE user_id=? AND id=?', (get_user_id(email, c), mfa_id))
	conn.commit()
	return c.rowcount > 0


def validate_totp_secret(secret):
	if not isinstance(secret, str) or secret.strip() == "":
		raise ValueError("No secret provided.")
	if len(secret) != 32:
		raise ValueError("Secret should be a 32 characters base32 string")


def provision_totp(email, env):
	secret = base64.b32encode(os.urandom(20)).decode('utf-8')
	validate_totp_secret(secret)

	uri = pyotp.TOTP(secret).provisioning_uri(
		name=email,
		issuer_name=env["PRIMARY_HOSTNAME"] + " Mail-in-a-Box Control Panel",
	)
	qr = qrcode.make(uri)
	byte_arr = io.BytesIO()
	qr.save(byte_arr, format='PNG')
	png_b64 = base64.b64encode(byte_arr.getvalue()).decode('utf-8')

	return {
		"type": "totp",
		"secret": secret,
		"qr_code_base64": png_b64,
	}


def validate_auth_mfa(email, request, env):
	mfa_state = get_mfa_state(email, env)
	if len(mfa_state) == 0:
		return (True, [])

	hints = set()
	for mfa_mode in mfa_state:
		if mfa_mode["type"] == "totp":
			token = request.headers.get('x-auth-token')
			if not token:
				hints.add("missing-totp-token")
				continue
			if hmac.compare_digest(token, mfa_mode['mru_token'] or ""):
				hints.add("invalid-totp-token")
				continue
			totp = pyotp.TOTP(mfa_mode["secret"])
			if not totp.verify(token, valid_window=1):
				hints.add("invalid-totp-token")
				continue
			set_mru_token(email, mfa_mode['id'], token, env)
			return (True, [])

	return (False, list(hints))


# ---------------- PASSKEYS (WEBAUTHN / FIDO2) ----------------

def list_passkeys(email, env):
	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)
	uid = get_user_id(email, c)
	c.execute(
		'SELECT id, credential_id, label, sign_count, created_at FROM webauthn_credentials WHERE user_id=? ORDER BY id DESC',
		(uid,),
	)
	return [
		{"id": r[0], "credential_id": r[1], "label": r[2] or "Passkey", "sign_count": r[3], "created_at": r[4]}
		for r in c.fetchall()
	]


def delete_passkey(email, passkey_id, env):
	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)
	uid = get_user_id(email, c)
	c.execute('DELETE FROM webauthn_credentials WHERE user_id=? AND id=?', (uid, int(passkey_id)))
	conn.commit()
	return c.rowcount > 0


def passkey_register_begin(email, rp_id, env):
	from webauthn import generate_registration_options, options_to_json
	from webauthn.helpers.structs import (
		AuthenticatorSelectionCriteria,
		PublicKeyCredentialDescriptor,
		ResidentKeyRequirement,
		UserVerificationRequirement,
	)

	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)
	uid = get_user_id(email, c)
	c.execute('SELECT credential_id FROM webauthn_credentials WHERE user_id=?', (uid,))
	existing = [PublicKeyCredentialDescriptor(id=_b64url_decode(r[0])) for r in c.fetchall()]

	options = generate_registration_options(
		rp_id=rp_id,
		rp_name=f"{env['PRIMARY_HOSTNAME']} Mail-in-a-Box",
		user_id=str(uid).encode("utf-8"),
		user_name=email,
		user_display_name=email,
		exclude_credentials=existing,
		authenticator_selection=AuthenticatorSelectionCriteria(
			resident_key=ResidentKeyRequirement.PREFERRED,
			user_verification=UserVerificationRequirement.PREFERRED,
		),
	)
	challenge_id = secrets.token_hex(16)
	_WEBAUTHN_CHALLENGES[f"reg:{challenge_id}"] = {
		"challenge": options.challenge,
		"email": email,
		"rp_id": rp_id,
	}
	return {
		"challenge_id": challenge_id,
		"options": json.loads(options_to_json(options)),
	}


def passkey_register_complete(email, challenge_id, credential_json, label, expected_origin, env):
	from webauthn import verify_registration_response

	state = _WEBAUTHN_CHALLENGES.pop(f"reg:{challenge_id}", None)
	if not state or state["email"] != email:
		raise ValueError("Passkey registration session expired. Please try again.")

	verification = verify_registration_response(
		credential=credential_json,
		expected_challenge=state["challenge"],
		expected_origin=expected_origin,
		expected_rp_id=state["rp_id"],
		require_user_verification=False,
	)

	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)
	uid = get_user_id(email, c)
	cred_id_str = _b64url_encode(verification.credential_id)
	pub_key_str = _b64url_encode(verification.credential_public_key)
	now_str = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
	c.execute(
		'INSERT INTO webauthn_credentials (user_id, credential_id, public_key, sign_count, label, created_at) VALUES (?, ?, ?, ?, ?, ?)',
		(uid, cred_id_str, pub_key_str, int(verification.sign_count), (label or "Passkey").strip()[:80], now_str),
	)
	conn.commit()
	return {"status": "ok", "label": (label or "Passkey").strip()[:80]}


def passkey_login_begin(email_hint, rp_id, env):
	from webauthn import generate_authentication_options, options_to_json
	from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement

	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)

	allow_creds = []
	if email_hint and email_hint.strip():
		try:
			uid = get_user_id(email_hint.strip(), c)
			c.execute('SELECT credential_id FROM webauthn_credentials WHERE user_id=?', (uid,))
			allow_creds = [PublicKeyCredentialDescriptor(id=_b64url_decode(r[0])) for r in c.fetchall()]
		except ValueError:
			allow_creds = []

	options = generate_authentication_options(
		rp_id=rp_id,
		allow_credentials=allow_creds if allow_creds else None,
		user_verification=UserVerificationRequirement.PREFERRED,
	)
	challenge_id = secrets.token_hex(16)
	_WEBAUTHN_CHALLENGES[f"auth:{challenge_id}"] = {
		"challenge": options.challenge,
		"rp_id": rp_id,
	}
	return {
		"challenge_id": challenge_id,
		"options": json.loads(options_to_json(options)),
	}


def passkey_login_complete(challenge_id, credential_json, expected_origin, env):
	from webauthn import verify_authentication_response

	state = _WEBAUTHN_CHALLENGES.pop(f"auth:{challenge_id}", None)
	if not state:
		raise ValueError("Passkey login challenge expired. Please try again.")

	cred_obj = json.loads(credential_json) if isinstance(credential_json, str) else credential_json
	raw_id = cred_obj.get("id") or cred_obj.get("rawId")
	if not raw_id:
		raise ValueError("Invalid passkey response (missing credential id).")

	conn, c = open_database(env, with_connection=True)
	_ensure_webauthn_table(conn, c)
	c.execute(
		"""
		SELECT wc.id, wc.public_key, wc.sign_count, u.email
		FROM webauthn_credentials wc
		JOIN users u ON u.id = wc.user_id
		WHERE wc.credential_id = ?
		""",
		(raw_id,),
	)
	row = c.fetchone()
	if not row:
		raise ValueError("This passkey is not registered on this Mail-in-a-Box.")

	rec_id, pub_key_str, sign_count, email = row
	verification = verify_authentication_response(
		credential=credential_json,
		expected_challenge=state["challenge"],
		expected_rp_id=state["rp_id"],
		expected_origin=expected_origin,
		credential_public_key=_b64url_decode(pub_key_str),
		credential_current_sign_count=int(sign_count),
		require_user_verification=False,
	)

	c.execute('UPDATE webauthn_credentials SET sign_count=? WHERE id=?', (int(verification.new_sign_count), rec_id))
	conn.commit()
	return email
