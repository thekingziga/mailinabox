#!/bin/bash
#########################################################
# This script is intended to be run like this:
#
#   curl https://mailinabox.email/setup.sh | sudo bash
#
#########################################################

if [ -z "$TAG" ]; then
	# If a version to install isn't explicitly given as an environment
	# variable, then install the latest version. But the latest version
	# depends on the machine's version of Ubuntu. Existing users need to
	# be able to upgrade to the latest version available for that version
	# of Ubuntu to satisfy the migration requirements.
	#
	# Also, the system status checks read this script for TAG = (without the
	# space, but if we put it in a comment it would confuse the status checks!)
	# to get the latest version, so the first such line must be the one that we
	# want to display in status checks.
	#
	# Allow point-release versions of the major releases, e.g. 22.04.1 is OK.
	UBUNTU_VERSION=$( lsb_release -d | sed 's/.*:\s*//' | sed 's/\([0-9]*\.[0-9]*\)\.[0-9]/\1/' )
	if [ "$UBUNTU_VERSION" == "Ubuntu 22.04 LTS" ]; then
		# This machine is running Ubuntu 22.04, which is supported by
		# Mail-in-a-Box versions 60 and later.
		# Fork tracks upstream v78 on main.
		TAG=main
	elif [ "$UBUNTU_VERSION" == "Ubuntu 18.04 LTS" ]; then
		# This machine is running Ubuntu 18.04, which is supported by
		# Mail-in-a-Box versions 0.40 through 5x.
		echo "Support is ending for Ubuntu 18.04."
		echo "Please immediately begin to migrate your data to"
		echo "a new machine running Ubuntu 22.04. See:"
		echo "https://mailinabox.email/maintenance.html#upgrade"
		TAG=v57a
	elif [ "$UBUNTU_VERSION" == "Ubuntu 14.04 LTS" ]; then
		# This machine is running Ubuntu 14.04, which is supported by
		# Mail-in-a-Box versions 1 through v0.30.
		echo "Ubuntu 14.04 is no longer supported."
		echo "The last version of Mail-in-a-Box supporting Ubuntu 14.04 will be installed."
		TAG=v0.30
	else
		echo "This script may be used only on a machine running Ubuntu 14.04, 18.04, or 22.04."
		exit 1
	fi
fi

# Are we running as root?
if [[ $EUID -ne 0 ]]; then
	echo "This script must be run as root. Did you leave out sudo?"
	exit 1
fi

# Default custom fork repository URL (always set before clone or remote update).
if [ -z "$SOURCE" ]; then
	SOURCE=https://github.com/thekingziga/mailinabox.git
fi

# Clone the Mail-in-a-Box repository if it doesn't exist.
if [ ! -d "$HOME/mailinabox" ]; then
	if [ ! -f /usr/bin/git ]; then
		echo "Installing git . . ."
		apt-get -q -q update
		DEBIAN_FRONTEND=noninteractive apt-get -q -q install -y git < /dev/null
		echo
	fi

	echo "Downloading Mail-in-a-Box $TAG. . ."
	git clone \
		-b "$TAG" \
		"$SOURCE" \
		"$HOME/mailinabox" \
		< /dev/null 2> /dev/null

	echo
fi

# Change directory to it.
cd "$HOME/mailinabox" || exit 1

# If origin points to upstream or another fork, update origin to our custom repository
CURRENT_REMOTE=$(git config --get remote.origin.url || true)
if [[ "$CURRENT_REMOTE" != *"/thekingziga/mailinabox"* ]]; then
	echo "Switching git origin remote to $SOURCE..."
	git remote set-url origin "$SOURCE"
	git remote add upstream https://github.com/mail-in-a-box/mailinabox.git 2>/dev/null || true
fi

# If there are locally modified files (e.g., manual Cloudflare API edits on a live server),
# back them up to a 0600 patch file in $HOME before resetting so the upgrade never aborts.
if [ -n "$(git diff --name-only 2>/dev/null)" ] || [ -n "$(git diff --cached --name-only 2>/dev/null)" ]; then
	BACKUP_PATCH="$HOME/mailinabox-local-changes-$(date +%Y%m%d-%H%M%S).patch"
	(umask 077; git diff HEAD > "$BACKUP_PATCH" 2>/dev/null || git diff > "$BACKUP_PATCH")
	echo "Backed up local modifications to $BACKUP_PATCH (mode 600)."
	git reset --hard -q
fi

# Ensure standard branch refspec exists (official MiaB single-tag clones omit refs/remotes/origin/*)
git config remote.origin.fetch "+refs/heads/*:refs/remotes/origin/*"

# If this repo was previously shallow-cloned, unshallow it so release tags (e.g. v78) are visible
if [ -f .git/shallow ]; then
	git fetch --unshallow --tags origin >/dev/null 2>&1 || true
fi

# Update repository to requested TAG or branch (including tags for version checks)
echo "Updating Mail-in-a-Box from $SOURCE ($TAG) . . ."
if git ls-remote --exit-code --heads origin "$TAG" >/dev/null 2>&1; then
	git fetch --tags --force --prune origin "+refs/heads/$TAG:refs/remotes/origin/$TAG" || exit 1
	git checkout -f -q -B "$TAG" "origin/$TAG" || exit 1
elif git ls-remote --exit-code --tags origin "$TAG" >/dev/null 2>&1; then
	git fetch --tags --force --prune origin "refs/tags/$TAG:refs/tags/$TAG" || exit 1
	git checkout -f -q "$TAG" || exit 1
else
	git fetch --tags --force --prune origin || exit 1
	git checkout -f -q "$TAG" || exit 1
fi
echo

# Start setup script.
setup/start.sh
