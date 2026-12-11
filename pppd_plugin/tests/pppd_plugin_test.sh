#!/bin/sh
# pppd_plugin_test.sh - check randnet_anykey.so against a real pppd.
#
# Runs two Debian pppds back to back over a pty (no modem): one as the
# authenticator (the randnetpi3 role) loading the plugin, the other as the
# dialling console answering CHAP with a key the authenticator does NOT have
# in chap-secrets. With randnet-accept-any-key the link must authenticate;
# without it (two controls) it must fail - proving the key really was wrong.
#
# Needs Docker with PPP in the kernel (Docker Desktop has it) and runs on
# macOS or Linux, not Windows. The plugin is compiled inside the container,
# against that image's pppd headers.
#
#   sh pppd_plugin/tests/pppd_plugin_test.sh                 # debian:13, pppd 2.5
#   IMAGE=debian:12 sh pppd_plugin/tests/pppd_plugin_test.sh # pppd 2.4
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(dirname "$HERE")
IMAGE=${IMAGE:-debian:13}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Tag per image so an IMAGE=debian:12 run does not shadow the debian:13 one.
TAG="randnet-plugin-test-$(printf '%s' "$IMAGE" | tr -c 'A-Za-z0-9_.-' '-')"
cat > "$WORK/Dockerfile" <<EOF
FROM $IMAGE
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    ppp ppp-dev gcc libc6-dev >/dev/null
EOF
docker build -q -t "$TAG" "$WORK" >/dev/null || { echo "docker build failed"; exit 1; }

docker run --rm --privileged -v "$SRC":/src:ro "$TAG" sh -c '
set -u
PPPD=/usr/sbin/pppd
$PPPD --version 2>&1 | head -1
cc -O2 -fPIC -shared -o /tmp/randnet_anykey.so /src/randnet_anykey.c || { echo BUILD_FAILED; exit 1; }
echo "built plugin, pppd_version stamp: $(strings /tmp/randnet_anykey.so | grep -E "^[0-9]+\.[0-9]+\.[0-9]+$" | head -1)"

# The authenticator expects SERVERKEY; the console answers with CONSOLEKEY.
echo "n64 Randnet SERVERKEY *" > /etc/ppp/chap-secrets
chmod 600 /etc/ppp/chap-secrets

# pppd runs /etc/ppp/ip-up only once IPv4 is up, i.e. after authentication and
# address negotiation, on both 2.4 and 2.5. Its marker is a version-proof
# "the link fully came up" signal.
printf "#!/bin/sh\ntouch /tmp/ipup.done\n" > /etc/ppp/ip-up
chmod 755 /etc/ppp/ip-up

run_case() {
    name=$1; server_auth_opts=$2
    rm -f /tmp/server.log /tmp/client.log /tmp/ipup.done
    # The console side: answer CHAP with CONSOLEKEY (via `password`, so it does
    # not read chap-secrets) and PROPOSE its own address, as the real Randnet
    # disk does. This exercises pppd address authorization, which the plugin
    # must also satisfy (allowed_address_hook) - a console that merely accepted
    # an assigned address would not catch the "not authorized" bug.
    client="$PPPD notty noauth user n64 password CONSOLEKEY \
        10.9.0.2:10.9.0.1 ipcp-accept-local lcp-echo-interval 0 \
        nodetach logfile /tmp/client.log"
    # The authenticator side: require CHAP, assign both addresses, run the
    # console side on the pty.
    timeout 25 $PPPD require-chap name Randnet $server_auth_opts \
        10.9.0.1:10.9.0.2 lcp-echo-interval 0 nodetach \
        logfile /tmp/server.log pty "$client" >/dev/null 2>&1 &
    SRV=$!
    for i in $(seq 1 20); do
        [ -f /tmp/ipup.done ] && break
        grep -qi "authentication fail\|Terminating" /tmp/server.log 2>/dev/null && break
        sleep 1
    done
    kill $SRV 2>/dev/null; wait $SRV 2>/dev/null
    up=no;     [ -f /tmp/ipup.done ] && up=yes
    hooked=no; grep -q "WITHOUT checking the key" /tmp/server.log 2>/dev/null && hooked=yes
    echo "CASE $name: ipv4_link_up=$up hook_ran=$hooked"
}

# Expected: accept_any brings the link up (via the hook); both controls fail.
run_case accept_any           "plugin /tmp/randnet_anykey.so randnet-accept-any-key"
run_case plugin_on_option_off "plugin /tmp/randnet_anykey.so"
run_case no_plugin            ""
'
