#!/usr/local/lib/mailinabox/env/bin/python

# Multi-target encrypted backup manager for Mail-in-a-Box:
# Supports Local Disk, Local SMB/CIFS (NAS), S3-compatible, rsync, and Backblaze B2,
# including multiple active targets simultaneously (e.g. SMB + S3), plus on-demand
# backup runs and streaming downloads to a local PC.

import contextlib
import datetime
import operator
import os
import os.path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import date

import dateutil.parser
import dateutil.relativedelta
import dateutil.tz
import rtyaml
from exclusiveprocess import Lock

from utils import load_environment, shell, wait_for_service

_BACKUP_RUN_JOB = {"status": "idle", "started_at": None, "finished_at": None, "log": []}
_BACKUP_JOB_LOCK = threading.Lock()


def _safe_target_id(tid):
	return re.sub(r"[^a-zA-Z0-9_-]", "", str(tid or "")) or uuid.uuid4().hex[:8]


def _normalize_target_entry(entry, backup_root):
	t = dict(entry)
	t["id"] = _safe_target_id(t.get("id") or uuid.uuid4().hex[:8])
	t["enabled"] = bool(t.get("enabled", True))
	t["min_age_in_days"] = max(1, int(t.get("min_age_in_days", 7) or 7))

	raw_target = t.get("target", "")
	ttype = t.get("type")
	if not ttype:
		if raw_target == "off":
			ttype = "off"
		elif raw_target == "local" or str(raw_target).startswith("file://"):
			ttype = "local"
		elif str(raw_target).startswith("smb://"):
			ttype = "smb"
		elif str(raw_target).startswith("s3://"):
			ttype = "s3"
		elif str(raw_target).startswith("rsync://"):
			ttype = "rsync"
		elif str(raw_target).startswith("b2://"):
			ttype = "b2"
		else:
			ttype = "local"
	t["type"] = ttype

	if ttype == "local":
		t["target"] = "file://" + os.path.join(backup_root, "encrypted")
		t.setdefault("name", "Local Disk")
	elif ttype == "smb":
		t.setdefault("name", f"SMB ({t.get('smb_host', 'NAS')})")
		t.setdefault("smb_host", "")
		t.setdefault("smb_share", "")
		t.setdefault("smb_path", "miab")
		t.setdefault("smb_user", "")
		t.setdefault("smb_pass", "")
		t.setdefault("smb_domain", "")
		t.setdefault("smb_vers", "3.0")
		t["target"] = f"smb://{t['smb_host']}/{t['smb_share'].strip('/')}/{t['smb_path'].strip('/')}"
	elif ttype == "s3":
		t.setdefault("name", "S3 Bucket")
		t.setdefault("target_user", "")
		t.setdefault("target_pass", "")
	elif ttype == "rsync":
		t.setdefault("name", "rsync over SSH")
	elif ttype == "b2":
		t.setdefault("name", "Backblaze B2")
	else:
		t.setdefault("name", "Disabled")
	return t


@contextlib.contextmanager
def mount_smb_if_needed(target_cfg, env):
	"""Mount an SMB/CIFS share temporarily for Duplicity / listing / downloads, then cleanly unmount."""
	if target_cfg.get("type") != "smb":
		yield target_cfg
		return

	host = target_cfg.get("smb_host", "").strip().strip("/")
	share = target_cfg.get("smb_share", "").strip().strip("/")
	subpath = target_cfg.get("smb_path", "").strip().strip("/")
	vers = target_cfg.get("smb_vers", "3.0").strip() or "3.0"
	if not host or not share:
		raise ValueError("SMB host and share name are required.")

	tid = _safe_target_id(target_cfg.get("id"))
	mount_point = os.path.join("/mnt/miab-smb", tid)
	os.makedirs(mount_point, exist_ok=True)

	# Write temporary 0600 credentials file so passwords never appear in ps/argv
	cred_fd, cred_path = tempfile.mkstemp(prefix="miab-smb-", suffix=".cred")
	try:
		with os.fdopen(cred_fd, "w", encoding="utf-8") as cf:
			cf.write(f"username={target_cfg.get('smb_user', '')}\n")
			cf.write(f"password={target_cfg.get('smb_pass', '')}\n")
			if target_cfg.get("smb_domain", "").strip():
				cf.write(f"domain={target_cfg['smb_domain'].strip()}\n")
		os.chmod(cred_path, 0o600)

		already_mounted = os.path.ismount(mount_point)
		if not already_mounted:
			opts = f"credentials={cred_path},vers={vers},iocharset=utf8,file_mode=0600,dir_mode=0700"
			code, out = shell(
				"check_output",
				["/bin/mount", "-t", "cifs", f"//{host}/{share}", mount_point, "-o", opts],
				capture_stderr=True,
				trap=True,
			)
			if code != 0:
				raise ValueError(f"Failed to mount SMB share //{host}/{share}: {out.strip()}")

		full_dir = os.path.join(mount_point, subpath) if subpath else mount_point
		os.makedirs(full_dir, exist_ok=True)

		mounted_cfg = dict(target_cfg)
		mounted_cfg["mounted_path"] = full_dir
		mounted_cfg["target"] = "file://" + full_dir
		yield mounted_cfg
	finally:
		if os.path.exists(cred_path):
			with contextlib.suppress(OSError):
				os.unlink(cred_path)
		if os.path.ismount(mount_point):
			shell("check_output", ["/bin/umount", mount_point], capture_stderr=True, trap=True)


def get_target_type(config):
	if config.get("type") in {"local", "smb", "s3", "rsync", "b2", "off"}:
		if config["type"] == "local":
			return "file"
		return config["type"]
	return str(config.get("target", "off")).split(":")[0]


def get_passphrase(env):
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	with open(os.path.join(backup_root, "secret_key.txt"), encoding="utf-8") as f:
		passphrase = f.readline().strip()
	if len(passphrase) < 43:
		raise Exception("secret_key.txt's first line is too short!")
	return passphrase


def get_duplicity_target_url(config):
	target = config["target"]
	if target.startswith("s3://"):
		from urllib.parse import urlsplit, urlunsplit
		parts = list(urlsplit(target))
		parts[1], parts[2] = parts[2].lstrip("/").split("/", 1)
		return urlunsplit(parts)
	return target


def get_duplicity_additional_args_for_target(config):
	target = config["target"]
	if target.startswith("rsync://"):
		from urllib.parse import urlsplit
		try:
			port = urlsplit(target).port
		except ValueError:
			port = 22
		if port is None:
			port = 22
		return [
			f"--ssh-options='-i /root/.ssh/id_rsa_miab -p {port}'",
			f"--rsync-options='-e \"/usr/bin/ssh -oStrictHostKeyChecking=no -oBatchMode=yes -p {port} -i /root/.ssh/id_rsa_miab\"'",
		]
	if target.startswith("s3://"):
		from urllib.parse import urlsplit, urlunsplit
		u = urlsplit(target)
		endpoint_url = urlunsplit(("https", u.hostname, "", "", ""))
		args = ["--s3-endpoint-url", endpoint_url]
		if u.username:
			args += ["--s3-region-name", u.username]
		return args
	return []


def get_duplicity_env_vars_for_target(config, env):
	d_env = {"PASSPHRASE": get_passphrase(env)}
	if config["target"].startswith("s3://"):
		d_env["AWS_ACCESS_KEY_ID"] = config.get("target_user", "")
		d_env["AWS_SECRET_ACCESS_KEY"] = config.get("target_pass", "")
		d_env["AWS_REQUEST_CHECKSUM_CALCULATION"] = "WHEN_REQUIRED"
		d_env["AWS_RESPONSE_CHECKSUM_VALIDATION"] = "WHEN_REQUIRED"
	return d_env


# Legacy wrappers kept for compatibility with external tools
def get_duplicity_additional_args(env):
	return get_duplicity_additional_args_for_target(get_backup_config(env))


def get_duplicity_env_vars(env):
	return get_duplicity_env_vars_for_target(get_backup_config(env), env)


def _get_cache_dir(env, target_cfg, multi_mode):
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	if not multi_mode:
		return os.path.join(backup_root, "cache")
	d = os.path.join(backup_root, "cache", _safe_target_id(target_cfg.get("id")))
	os.makedirs(d, exist_ok=True)
	return d


def list_target_files(config):
	import urllib.parse
	try:
		target = urllib.parse.urlparse(config["target"])
	except ValueError:
		return "invalid target"

	if target.scheme == "file":
		if not os.path.exists(target.path):
			return []
		return [
			(fn, os.path.getsize(os.path.join(target.path, fn)))
			for fn in os.listdir(target.path)
			if os.path.isfile(os.path.join(target.path, fn))
		]

	if target.scheme == "rsync":
		rsync_fn_size_re = re.compile(r".*    ([^ ]*) [^ ]* [^ ]* (.*)")
		user_host, *_ = target.netloc.rsplit(":", 1)
		try:
			port = target.port
		except ValueError:
			port = 22
		if port is None:
			port = 22

		target_path = target.path
		if not target_path.endswith("/"):
			target_path += "/"
		target_path = target_path.removeprefix("/")

		rsync_command = [
			"rsync",
			"-e",
			f"/usr/bin/ssh -i /root/.ssh/id_rsa_miab -oStrictHostKeyChecking=no -oBatchMode=yes -p {port}",
			"--list-only",
			"-r",
			f"{user_host}:{target_path}",
		]
		code, listing = shell("check_output", rsync_command, trap=True, capture_stderr=True)
		if code == 0:
			ret = []
			for l in listing.split("\n"):
				match = rsync_fn_size_re.match(l)
				if match:
					ret.append((match.groups()[1], int(match.groups()[0].replace(",", ""))))
			return ret
		if "Permission denied (publickey)." in listing:
			reason = "Invalid user or check you correctly copied the SSH key."
		elif "No such file or directory" in listing:
			reason = f"Provided path {target_path} is invalid."
		elif "Network is unreachable" in listing:
			reason = f"The IP address {target.hostname} is unreachable."
		elif "Could not resolve hostname" in listing:
			reason = f"The hostname {target.hostname} cannot be resolved."
		else:
			reason = "Connection failed. Check host/path/SSH key."
		raise ValueError(f"Connection to rsync host failed: {reason}")

	if target.scheme == "s3":
		import boto3.s3
		from botocore.exceptions import ClientError

		bucket_path = target.path.lstrip("/")
		bucket, _, path = bucket_path.partition("/")
		if path and not path.endswith("/"):
			path += "/"
		if bucket == "":
			raise ValueError("Enter an S3 bucket name.")

		try:
			if config.get("target_user", "") == "" and config.get("target_pass", "") == "":
				s3 = boto3.client("s3", endpoint_url=f"https://{target.hostname}")
			else:
				s3 = boto3.client(
					"s3",
					endpoint_url=f"https://{target.hostname}",
					aws_access_key_id=config["target_user"],
					aws_secret_access_key=config["target_pass"],
				)
			paginator = s3.get_paginator("list_objects_v2")
			backup_list = []
			for page in paginator.paginate(Bucket=bucket, Prefix=path):
				for key in page.get("Contents", []):
					backup_list.append((key["Key"][len(path):], key["Size"]))
		except ClientError as e:
			raise ValueError(str(e))
		return backup_list

	if target.scheme == "b2":
		from b2sdk.v1 import B2Api, InMemoryAccountInfo
		from b2sdk.v1.exception import NonExistentBucket

		info = InMemoryAccountInfo()
		b2_api = B2Api(info)
		b2_application_keyid = target.netloc[: target.netloc.index(":")]
		b2_application_key = urllib.parse.unquote(target.netloc[target.netloc.index(":") + 1 : target.netloc.index("@")])
		b2_bucket = target.netloc[target.netloc.index("@") + 1 :]
		try:
			b2_api.authorize_account("production", b2_application_keyid, b2_application_key)
			bucket = b2_api.get_bucket_by_name(b2_bucket)
		except NonExistentBucket:
			raise ValueError("B2 Bucket does not exist. Please double check your information!")
		return [(key.file_name, key.size) for key, _ in bucket.ls()]

	raise ValueError(config["target"])


def _backup_status_single(target_cfg, env, multi_mode=False):
	if target_cfg.get("target") == "off" or not target_cfg.get("enabled", True):
		return {"backups": [], "unmatched_file_size": 0, "disabled": True}

	backups = {}
	now = datetime.datetime.now(dateutil.tz.tzlocal())
	backup_cache_dir = _get_cache_dir(env, target_cfg, multi_mode)

	def reldate(d, ref, clip):
		if ref < d:
			return clip
		rd = dateutil.relativedelta.relativedelta(ref, d)
		if rd.years > 1:
			return "%d years, %d months" % (rd.years, rd.months)
		if rd.years == 1:
			return "%d year, %d months" % (rd.years, rd.months)
		if rd.months > 1:
			return "%d months, %d days" % (rd.months, rd.days)
		if rd.months == 1:
			return "%d month, %d days" % (rd.months, rd.days)
		if rd.days >= 7:
			return "%d days" % rd.days
		if rd.days > 1:
			return "%d days, %d hours" % (rd.days, rd.hours)
		if rd.days == 1:
			return "%d day, %d hours" % (rd.days, rd.hours)
		return "%d hours, %d minutes" % (rd.hours, rd.minutes)

	def parse_line(line):
		keys = line.strip().split()
		dt = dateutil.parser.parse(keys[1]).astimezone(dateutil.tz.tzlocal())
		return {
			"date": keys[1],
			"date_str": dt.strftime("%Y-%m-%d %X") + " " + (now.tzname() or ""),
			"date_delta": reldate(dt, now, "the future?"),
			"full": keys[0] == "full",
			"size": 0,
			"volumes": int(keys[2]),
		}

	with mount_smb_if_needed(target_cfg, env) as active_cfg:
		code, collection_status = shell(
			"check_output",
			[
				"/usr/bin/duplicity",
				"collection-status",
				"--archive-dir",
				backup_cache_dir,
				"--gpg-options",
				"'--cipher-algo=AES256'",
				"--log-fd",
				"1",
				*get_duplicity_additional_args_for_target(active_cfg),
				get_duplicity_target_url(active_cfg),
			],
			get_duplicity_env_vars_for_target(active_cfg, env),
			trap=True,
		)
		if code != 0:
			raise Exception("Something is wrong with the backup: " + collection_status)
		for line in collection_status.split("\n"):
			if line.startswith((" full", " inc")):
				b = parse_line(line)
				backups[b["date"]] = b

		unmatched_file_size = 0
		for fn, size in list_target_files(active_cfg):
			m = re.match(r"duplicity-(full|full-signatures|(inc|new-signatures)\.(?P<incbase>\d+T\d+Z)\.to)\.(?P<date>\d+T\d+Z)\.", fn)
			if not m:
				continue
			key = m.group("date")
			if key in backups:
				backups[key]["size"] += size
			else:
				unmatched_file_size += size

	backups = sorted(backups.values(), key=operator.itemgetter("date"), reverse=True)

	incremental_count = 0
	incremental_size = 0
	first_date = None
	first_full_size = None
	first_full_date = None
	for bak in backups:
		if first_date is None:
			first_date = dateutil.parser.parse(bak["date"])
		if bak["full"]:
			first_full_size = bak["size"]
			first_full_date = dateutil.parser.parse(bak["date"])
			break
		incremental_count += 1
		incremental_size += bak["size"]

	deleted_in = None
	min_age = int(target_cfg.get("min_age_in_days", 7))
	if incremental_count > 0 and incremental_size > 0 and first_full_size is not None:
		est_days_to_next_full = (0.5 * first_full_size - incremental_size) / (incremental_size / incremental_count)
		est_time_of_next_full = first_date + datetime.timedelta(days=est_days_to_next_full)
		est_time_of_next_full = min(est_time_of_next_full, first_full_date + datetime.timedelta(days=min_age * 10 + 1))
		est_deleted_on = max(est_time_of_next_full, first_date + datetime.timedelta(days=min_age))
		deleted_in = "approx. %d days" % round((est_deleted_on - now).total_seconds() / 60 / 60 / 24 + 0.5)

	saw_full = False
	for bak in backups:
		if deleted_in:
			bak["deleted_in"] = deleted_in
		if bak["full"]:
			saw_full = True
			deleted_in = None
		elif saw_full and not deleted_in:
			deleted_in = reldate(now, dateutil.parser.parse(bak["date"]) + datetime.timedelta(days=min_age), "on next daily backup")
			bak["deleted_in"] = deleted_in

	return {
		"backups": backups,
		"unmatched_file_size": unmatched_file_size,
	}


def backup_status(env):
	config = get_backup_config(env)
	targets = config.get("targets", [])
	active_targets = [t for t in targets if t.get("enabled", True) and t.get("type") != "off"]
	if not active_targets:
		return {"targets": []}

	multi_mode = len(targets) > 1 or bool(config.get("_has_targets_list"))
	target_results = []
	primary_backups = []
	primary_unmatched = 0

	for idx, t in enumerate(active_targets):
		item = {
			"id": t["id"],
			"name": t.get("name", t["type"].upper()),
			"type": t["type"],
			"backups": [],
			"unmatched_file_size": 0,
			"error": None,
		}
		try:
			st = _backup_status_single(t, env, multi_mode=multi_mode)
			item["backups"] = st.get("backups", [])
			item["unmatched_file_size"] = st.get("unmatched_file_size", 0)
			if idx == 0 or not primary_backups:
				primary_backups = item["backups"]
				primary_unmatched = item["unmatched_file_size"]
		except Exception as e:
			item["error"] = str(e)
		target_results.append(item)

	return {
		"backups": primary_backups,
		"unmatched_file_size": primary_unmatched,
		"targets": target_results,
	}


def should_force_full(target_cfg, env, multi_mode=False):
	inc_size = 0
	weekend = date.today().weekday() >= 5
	st = _backup_status_single(target_cfg, env, multi_mode=multi_mode)
	for bak in st["backups"]:
		if not bak["full"]:
			inc_size += bak["size"]
		else:
			if weekend:
				if inc_size > 0.5 * bak["size"]:
					return True
				if dateutil.parser.parse(bak["date"]) + datetime.timedelta(days=target_cfg["min_age_in_days"] * 10 + 1) < datetime.datetime.now(dateutil.tz.tzlocal()):
					return True
			return False
	return True


def perform_backup(full_backup, progress_cb=None):
	env = load_environment()
	Lock(die=True).forever()

	config = get_backup_config(env)
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	backup_dir = os.path.join(backup_root, "encrypted")
	targets = [t for t in config.get("targets", []) if t.get("enabled", True) and t.get("type") != "off"]
	if not targets:
		return

	multi_mode = len(config.get("targets", [])) > 1 or bool(config.get("_has_targets_list"))

	# Determine full vs incr per target before stopping mail services
	target_plans = []
	for t in targets:
		try:
			do_full = full_backup or should_force_full(t, env, multi_mode=multi_mode)
			target_plans.append((t, do_full))
		except Exception as e:
			msg = f"Target '{t.get('name', t['id'])}' pre-check failed: {e}"
			print(msg)
			if progress_cb:
				progress_cb(msg)
			# Still attempt full backup if collection-status failed on empty target
			target_plans.append((t, True))

	def service_command(service, command, quit=None):
		code, ret = shell("check_output", ["/usr/sbin/service", service, command], capture_stderr=True, trap=True)
		if code != 0 and quit:
			print(ret)
			sys.exit(code)

	if progress_cb:
		progress_cb("Stopping mail/web services cleanly for consistent backup snapshot...")
	service_command("php8.0-fpm", "stop", quit=False)
	service_command("radicale", "stop", quit=False)
	service_command("postfix", "stop", quit=True)
	service_command("dovecot", "stop", quit=True)
	service_command("postgrey", "stop", quit=True)

	pre_script = os.path.join(backup_root, "before-backup")
	if os.path.exists(pre_script):
		shell("check_call", ["su", env["STORAGE_USER"], "-c", pre_script, targets[0]["target"]], env=env)

	errors = []
	try:
		for t, do_full in target_plans:
			tname = t.get("name", t["id"])
			cache_dir = _get_cache_dir(env, t, multi_mode)
			if progress_cb:
				progress_cb(f"Backing up to '{tname}' ({'full' if do_full else 'incremental'})...")
			try:
				with mount_smb_if_needed(t, env) as active_cfg:
					shell(
						"check_call",
						[
							"/usr/bin/duplicity",
							"full" if do_full else "incr",
							"--verbosity",
							"warning",
							"--no-print-statistics",
							"--archive-dir",
							cache_dir,
							"--exclude",
							backup_root,
							"--exclude",
							os.path.join(env["STORAGE_ROOT"], "owncloud-backup"),
							"--volsize",
							"250",
							"--gpg-options",
							"'--cipher-algo=AES256'",
							"--allow-source-mismatch",
							*get_duplicity_additional_args_for_target(active_cfg),
							env["STORAGE_ROOT"],
							get_duplicity_target_url(active_cfg),
						],
						get_duplicity_env_vars_for_target(active_cfg, env),
					)
				if progress_cb:
					progress_cb(f"Completed backup to '{tname}'.")
			except Exception as e:
				err = f"Backup to '{tname}' failed: {e}"
				print(err)
				errors.append(err)
				if progress_cb:
					progress_cb(err)
	finally:
		service_command("postgrey", "start", quit=False)
		service_command("dovecot", "start", quit=False)
		service_command("postfix", "start", quit=False)
		service_command("radicale", "start", quit=False)
		service_command("php8.0-fpm", "start", quit=False)

	# Cleanup & retention per target after services are back up
	for t, _ in target_plans:
		cache_dir = _get_cache_dir(env, t, multi_mode)
		try:
			with mount_smb_if_needed(t, env) as active_cfg:
				d_env = get_duplicity_env_vars_for_target(active_cfg, env)
				d_args = get_duplicity_additional_args_for_target(active_cfg)
				d_url = get_duplicity_target_url(active_cfg)
				shell(
					"check_call",
					["/usr/bin/duplicity", "remove-older-than", "%dD" % t["min_age_in_days"], "--verbosity", "error", "--archive-dir", cache_dir, "--force", *d_args, d_url],
					d_env,
				)
				shell(
					"check_call",
					["/usr/bin/duplicity", "cleanup", "--verbosity", "error", "--archive-dir", cache_dir, "--force", *d_args, d_url],
					d_env,
				)
		except Exception as e:
			print(f"Retention cleanup for '{t.get('name', t['id'])}' failed: {e}")

	if any(t.get("type") == "local" for t in targets) and os.path.exists(backup_dir):
		shell("check_call", ["/bin/chown", "-R", env["STORAGE_USER"], backup_dir])

	post_script = os.path.join(backup_root, "after-backup")
	if os.path.exists(post_script):
		shell("check_call", ["su", env["STORAGE_USER"], "-c", post_script, targets[0]["target"]], env=env)

	wait_for_service(25, True, env, 10)
	wait_for_service(993, True, env, 10)

	if errors:
		raise RuntimeError("; ".join(errors))


def start_backup_job(full_backup=False):
	with _BACKUP_JOB_LOCK:
		if _BACKUP_RUN_JOB["status"] == "running":
			return dict(_BACKUP_RUN_JOB)
		_BACKUP_RUN_JOB.update({
			"status": "running",
			"started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
			"finished_at": None,
			"log": ["Starting manual backup job..."],
		})

	def _worker():
		try:
			def cb(msg):
				with _BACKUP_JOB_LOCK:
					_BACKUP_RUN_JOB["log"].append(msg)
			perform_backup(full_backup, progress_cb=cb)
			with _BACKUP_JOB_LOCK:
				_BACKUP_RUN_JOB["status"] = "done"
				_BACKUP_RUN_JOB["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
				_BACKUP_RUN_JOB["log"].append("All backup tasks finished successfully.")
		except Exception as e:
			with _BACKUP_JOB_LOCK:
				_BACKUP_RUN_JOB["status"] = "error"
				_BACKUP_RUN_JOB["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
				_BACKUP_RUN_JOB["log"].append(f"ERROR: {e}")

	threading.Thread(target=_worker, daemon=True).start()
	with _BACKUP_JOB_LOCK:
		return dict(_BACKUP_RUN_JOB)


def get_backup_job_status():
	with _BACKUP_JOB_LOCK:
		return dict(_BACKUP_RUN_JOB)


def stream_live_data_targz(env):
	"""Stream a decrypted .tar archive of $STORAGE_ROOT (excluding backup/) with minimal CPU/IO impact."""
	storage_root = env["STORAGE_ROOT"]
	# Use uncompressed tar + nice/ionice so downloading multi-GB mail archives uses
	# almost 0% CPU and does not slow down live Postfix/Dovecot mail delivery.
	cmd = [
		"/usr/bin/nice",
		"-n",
		"19",
		"/usr/bin/ionice",
		"-c",
		"3",
		"/bin/tar",
		"-cf",
		"-",
		"--warning=no-file-changed",
		"--exclude=./backup",
		"--exclude=./owncloud-backup",
		"-C",
		storage_root,
		".",
	]
	proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
	try:
		while True:
			chunk = proc.stdout.read(65536)
			if not chunk:
				break
			yield chunk
	finally:
		proc.stdout.close()
		proc.wait()


def stream_encrypted_backup_tar(env, target_id=None, include_key=False):
	"""Stream a .tar of the encrypted Duplicity files (local or mounted SMB target) plus optional secret_key.txt."""
	config = get_backup_config(env)
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	target_cfg = None
	for t in config.get("targets", []):
		if target_id and t["id"] == target_id:
			target_cfg = t
			break
	if target_cfg is None:
		# Prefer local target, then SMB target
		for pref in ("local", "smb"):
			for t in config.get("targets", []):
				if t.get("type") == pref and t.get("enabled", True):
					target_cfg = t
					break
			if target_cfg:
				break

	if target_cfg is None or target_cfg.get("type") not in {"local", "smb"}:
		# Fall back to local encrypted directory if present
		enc_dir = os.path.join(backup_root, "encrypted")
		if not os.path.isdir(enc_dir):
			raise ValueError("No local or SMB encrypted backup directory is available to stream directly.")
		target_cfg = {"type": "local", "target": "file://" + enc_dir}

	with mount_smb_if_needed(target_cfg, env) as active_cfg:
		src_dir = active_cfg.get("mounted_path") or active_cfg["target"].replace("file://", "", 1)
		if not os.path.isdir(src_dir) or not os.listdir(src_dir):
			raise ValueError("Encrypted backup directory is empty — run a backup first.")
		cmd = ["/bin/tar", "-cf", "-", "-C", src_dir, "."]
		if include_key:
			key_file = os.path.join(backup_root, "secret_key.txt")
			if os.path.exists(key_file):
				cmd = ["/bin/tar", "-cf", "-", "-C", src_dir, ".", "-C", backup_root, "secret_key.txt"]
		proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
		try:
			while True:
				chunk = proc.stdout.read(65536)
				if not chunk:
					break
				yield chunk
		finally:
			proc.stdout.close()
			proc.wait()


def run_duplicity_verification():
	env = load_environment()
	config = get_backup_config(env)
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	targets = [t for t in config.get("targets", []) if t.get("enabled", True) and t.get("type") != "off"]
	multi_mode = len(config.get("targets", [])) > 1 or bool(config.get("_has_targets_list"))
	for t in targets:
		cache_dir = _get_cache_dir(env, t, multi_mode)
		with mount_smb_if_needed(t, env) as active_cfg:
			shell(
				"check_call",
				[
					"/usr/bin/duplicity",
					"--verbosity",
					"info",
					"verify",
					"--compare-data",
					"--archive-dir",
					cache_dir,
					"--exclude",
					backup_root,
					"--exclude",
					os.path.join(env["STORAGE_ROOT"], "owncloud-backup"),
					*get_duplicity_additional_args_for_target(active_cfg),
					get_duplicity_target_url(active_cfg),
					env["STORAGE_ROOT"],
				],
				get_duplicity_env_vars_for_target(active_cfg, env),
			)


def run_duplicity_restore(args):
	env = load_environment()
	config = get_backup_config(env)
	t = [x for x in config.get("targets", []) if x.get("enabled", True) and x.get("type") != "off"][0]
	multi_mode = len(config.get("targets", [])) > 1 or bool(config.get("_has_targets_list"))
	cache_dir = _get_cache_dir(env, t, multi_mode)
	with mount_smb_if_needed(t, env) as active_cfg:
		shell(
			"check_call",
			[
				"/usr/bin/duplicity",
				"restore",
				"--archive-dir",
				cache_dir,
				*get_duplicity_additional_args_for_target(active_cfg),
				get_duplicity_target_url(active_cfg),
				*args,
			],
			get_duplicity_env_vars_for_target(active_cfg, env),
		)


def print_duplicity_command():
	import shlex
	env = load_environment()
	config = get_backup_config(env)
	t = [x for x in config.get("targets", []) if x.get("enabled", True) and x.get("type") != "off"][0]
	multi_mode = len(config.get("targets", [])) > 1 or bool(config.get("_has_targets_list"))
	cache_dir = _get_cache_dir(env, t, multi_mode)
	for k, v in get_duplicity_env_vars_for_target(t, env).items():
		print(f"export {k}={shlex.quote(v)}")
	print(
		"duplicity",
		"{command}",
		shlex.join(["--archive-dir", cache_dir, *get_duplicity_additional_args_for_target(t), get_duplicity_target_url(t)]),
	)


def backup_set_targets(env, targets_list):
	"""Save and validate a multi-target backup configuration."""
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	existing = get_backup_config(env, for_save=True)
	existing_by_id = {t.get("id"): t for t in existing.get("targets", []) if isinstance(t, dict)}

	normalized = []
	for raw in targets_list:
		tid = _safe_target_id(raw.get("id"))
		prev = existing_by_id.get(tid, {})
		merged = dict(prev)
		merged.update(raw)
		merged["id"] = tid

		# Preserve stored secret if UI sent blank/masked placeholder
		for secret_key in ("target_pass", "smb_pass"):
			val = raw.get(secret_key, "")
			if (not val or str(val).startswith("••••")) and prev.get(secret_key):
				merged[secret_key] = prev[secret_key]

		norm = _normalize_target_entry(merged, backup_root)

		# Validate enabled targets before saving
		if norm.get("enabled", True) and norm["type"] not in {"off", "local"}:
			try:
				with mount_smb_if_needed(norm, env) as active_cfg:
					list_target_files(active_cfg)
			except ValueError as e:
				return f"Target '{norm.get('name', norm['id'])}': {e}"
		normalized.append(norm)

	new_cfg = {
		"targets": normalized,
		"min_age_in_days": normalized[0]["min_age_in_days"] if normalized else 7,
		"target": normalized[0]["target"] if normalized else "off",
	}
	if normalized and normalized[0].get("type") == "s3":
		new_cfg["target_user"] = normalized[0].get("target_user", "")
		new_cfg["target_pass"] = normalized[0].get("target_pass", "")

	write_backup_config(env, new_cfg)
	return "OK"


def backup_set_custom(env, target, target_user, target_pass, min_age):
	# Legacy single-target API compatibility
	if isinstance(min_age, str) and min_age.strip():
		min_age = int(min_age)
	elif not min_age:
		min_age = 3
	entry = {
		"id": "primary",
		"name": "Primary Backup",
		"target": target,
		"target_user": target_user,
		"target_pass": target_pass,
		"min_age_in_days": min_age,
		"enabled": target != "off",
	}
	return backup_set_targets(env, [] if target == "off" else [entry])


def get_backup_config(env, for_save=False, for_ui=False):
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")

	config = {
		"min_age_in_days": 3,
		"target": "local",
	}
	try:
		with open(os.path.join(backup_root, "custom.yaml"), encoding="utf-8") as f:
			custom_config = rtyaml.load(f)
		if isinstance(custom_config, dict):
			config.update(custom_config)
	except Exception:
		pass

	has_targets_list = isinstance(config.get("targets"), list)
	if has_targets_list:
		targets = [_normalize_target_entry(t, backup_root) for t in config["targets"] if isinstance(t, dict)]
	else:
		if config.get("target") == "off":
			targets = []
		else:
			targets = [
				_normalize_target_entry(
					{
						"id": "primary",
						"name": "Primary Backup",
						"target": config.get("target", "local"),
						"target_user": config.get("target_user", ""),
						"target_pass": config.get("target_pass", ""),
						"min_age_in_days": config.get("min_age_in_days", 3),
						"enabled": True,
					},
					backup_root,
				)
			]

	config["targets"] = targets
	config["_has_targets_list"] = has_targets_list

	if for_save:
		return config

	if for_ui:
		safe_targets = []
		for t in targets:
			st = dict(t)
			st["has_target_pass"] = bool(st.get("target_pass"))
			st["has_smb_pass"] = bool(st.get("smb_pass"))
			st.pop("target_pass", None)
			st.pop("smb_pass", None)
			safe_targets.append(st)
		config["targets"] = safe_targets
		for field in ("target_user", "target_pass"):
			config.pop(field, None)

	config["file_target_directory"] = os.path.join(backup_root, "encrypted")
	config["enc_pw_file"] = os.path.join(backup_root, "secret_key.txt")
	if config.get("target") == "local":
		config["target"] = "file://" + config["file_target_directory"]
	ssh_pub_key = os.path.join("/root", ".ssh", "id_rsa_miab.pub")
	if os.path.exists(ssh_pub_key):
		with open(ssh_pub_key, encoding="utf-8") as f:
			config["ssh_pub_key"] = f.read()

	return config


def write_backup_config(env, newconfig):
	backup_root = os.path.join(env["STORAGE_ROOT"], "backup")
	os.makedirs(backup_root, exist_ok=True)
	fn = os.path.join(backup_root, "custom.yaml")
	# Strip internal flags before saving
	to_save = {k: v for k, v in newconfig.items() if not k.startswith("_")}
	with open(fn, "w", encoding="utf-8") as f:
		f.write(rtyaml.dump(to_save))
	os.chmod(fn, 0o600)


if __name__ == "__main__":
	if sys.argv[-1] == "--verify":
		run_duplicity_verification()
	elif sys.argv[-1] == "--list":
		cfg = get_backup_config(load_environment())
		for t in cfg.get("targets", []):
			with mount_smb_if_needed(t, load_environment()) as active:
				for fn, size in list_target_files(active):
					print(f"{t['id']}\t{fn}\t{size}")
	elif sys.argv[-1] == "--status":
		ret = backup_status(load_environment())
		print(rtyaml.dump(ret.get("targets", [])))
	elif len(sys.argv) >= 2 and sys.argv[1] == "--restore":
		run_duplicity_restore(sys.argv[2:])
	elif sys.argv[-1] == "--duplicity-command":
		print_duplicity_command()
	else:
		full_backup = "--full" in sys.argv
		perform_backup(full_backup)
