#!/bin/sh
# Runs manannan-keycheck on a copy of this node's state, never the node's own:
# copies /var/lib/manannan and the cluster key to /var/tmp/kc06, runs 0.6's
# upgrade-custody and then the keycheck on the copy, each in a network
# namespace of its own with the unit's credential, and shreds the copy.
# /root/kc06.tgz holds kc06/ with manannan, manannan-keycheck, the Dannan and
# Dagda libraries they were built against, and SUMS. Run as root on the node.
# Usage: kc06-run.sh <expected hostname> <cluster name> <cluster domain> <cluster key file>
set -eu
[ "$(hostname)" = "$1" ] || { echo "wrong host: $(hostname)"; exit 9; }
D=/var/tmp/kc06
rm -rf "$D"; mkdir -m 700 "$D"
tar xzf /root/kc06.tgz -C /var/tmp
(cd "$D" && sha256sum -c --quiet SUMS)
cp -a /var/lib/manannan "$D/state"
rm -f "$D/state/.dannan.lock"
cp "$4" "$D/cluster.key"
printf 'cluster:\n  key: %s/cluster.key\n  name: %s\n  domain: %s\n' "$D" "$2" "$3" > "$D/kc.yaml"
chown -R manannan:manannan "$D"
run() { systemd-run --wait --pipe --quiet -p User=manannan -p PrivateNetwork=yes -p ImportCredential=manannan-custody -p Environment=LD_LIBRARY_PATH=$D "$@"; }
echo "== upgrade-custody (on the copy)"
run "$D/manannan" upgrade-custody --config "$D/kc.yaml" --cluster-state "$D/state" --cluster-custody-credential manannan-custody || echo "upgrade-custody exit $?"
echo "== keycheck (on the copy)"
rc=0; run "$D/manannan-keycheck" --config "$D/kc.yaml" --cluster-state "$D/state" --cluster-custody-credential manannan-custody > "$D/out" 2>&1 || rc=$?
cat "$D/out"
echo "== keycheck exit $rc"
find "$D" -type f -exec shred -u {} + ; rm -rf "$D"
echo "== copy shredded; service: $(systemctl is-active manannan)"
