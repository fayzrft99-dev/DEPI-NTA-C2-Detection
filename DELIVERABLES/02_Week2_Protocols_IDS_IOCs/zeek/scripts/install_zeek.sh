#!/bin/bash
# Runs as root inside the WSL1 Ubuntu 24.04 distro on PC1_V.
# Installs the official Zeek LTS core package from the Zeek project's OBS repository (security:zeek).
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' > /etc/apt/sources.list.d/security_zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor > /etc/apt/trusted.gpg.d/security_zeek.gpg
apt-get update
apt-get install -y --no-install-recommends zeek-lts-core
apt-get clean
/opt/zeek/bin/zeek --version
echo INSTALL_OK
