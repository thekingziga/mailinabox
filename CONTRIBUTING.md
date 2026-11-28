# Contributing

This repository is an **unofficial fork** of [Mail-in-a-Box](https://github.com/mail-in-a-box/mailinabox). Contributions, bug reports, and pull requests for fork features are welcome here!

> **Tip:** If your fix applies to core Mail-in-a-Box (and not just fork-specific features like Radicale, Passkeys, Multi-Provider ACME, or the Web Updater), please consider contributing it to [upstream Mail-in-a-Box](https://github.com/mail-in-a-box/mailinabox) as well.

## Development

To start developing on this fork, clone the repository and familiarize yourself with the code:

    $ git clone https://github.com/thekingziga/mailinabox.git
    $ cd mailinabox

### Keeping in Sync with Upstream

Add the official repository as an `upstream` remote:

    $ git remote add upstream https://github.com/mail-in-a-box/mailinabox.git
    $ git fetch upstream --tags

### Vagrant and VirtualBox

We recommend you use [Vagrant](https://www.vagrantup.com/intro/getting-started/install.html) and [VirtualBox](https://www.virtualbox.org/wiki/Downloads) for local VM development. Please install them first.

With Vagrant set up, the following should boot up Mail-in-a-Box inside a virtual machine:

    $ vagrant up --provision

_If you're seeing an error message about your *IP address being listed in the Spamhaus Block List*, simply uncomment the `export SKIP_NETWORK_CHECKS=1` line in `Vagrantfile`. It's normal, you're probably using a dynamic IP address assigned by your Internet provider–they're almost all listed._

### Modifying your `hosts` file

After a while, Mail-in-a-Box will be available at `192.168.56.4` (unless you changed that in your `Vagrantfile`). To be able to use the web-based bits, we recommend to add a hostname to your `hosts` file:

    $ echo "192.168.56.4 mailinabox.lan" | sudo tee -a /etc/hosts

You should now be able to navigate to `https://mailinabox.lan/admin` using your browser. There should be an initial admin user with the name `me@mailinabox.lan` and the password `12345678`.

### Making changes

Your working copy will be mounted inside your VM at `/vagrant`. Any change you make locally will appear inside your VM automatically.

Running `vagrant up --provision` again will repeat the installation with your modifications.

Alternatively, you can also ssh into the VM using:

    $ vagrant ssh

Once inside the VM, you can re-run individual parts of the setup like in this example:

    vm$ cd /vagrant
    vm$ sudo setup/radicale.sh # replace with script you'd like to re-run

### Syntax Checks Before Opening a PR

Before committing changes, please run basic checks across modified Python, Bash, and template files:

    $ python3 -m py_compile management/*.py tools/*.py
    $ bash -n setup/*.sh

## Public domain

This project is in the public domain. Copyright and related rights in the work worldwide are waived through the [CC0 1.0 Universal public domain dedication][CC0]. See the LICENSE file in this directory.

All contributions to this project must be released under the same CC0 waiver. By submitting a pull request or patch, you are agreeing to comply with this waiver of copyright interest.

[CC0]: http://creativecommons.org/publicdomain/zero/1.0/

## Code of Conduct

This project has a [Code of Conduct](CODE_OF_CONDUCT.md). Please review it when joining our community.
