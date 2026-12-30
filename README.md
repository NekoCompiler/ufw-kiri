# ufw-kiri
Fix UFW's firewall bypass on the Kiri container runtime: a Python 3.13+ CLI inspired by chaifeng/ufw-docker that keeps `ufw route allow` rules familiar while compiling them into an isolated `inet ufw_kiri` nftables table (forward priority 10) scoped to `kiri*` bridges. Zero third-party deps.
