/*
 * randnet_anykey.c - a pppd plugin that accepts any CHAP key.
 *
 * randnetpi3 lets a Nintendo 64 Randnet disk dial in. pppd is the CHAP
 * authenticator and checks the disk's answer against the one key in
 * /etc/ppp/chap-secrets. But a Randnet disk and a Mario Artist Communication
 * Kit often carry different keys, and a disk's key can be changed by the
 * server, so one key in chap-secrets does not fit every disk.
 *
 * With this plugin loaded AND the option `randnet-accept-any-key` given, pppd
 * still sends the disk its CHAP challenge (the disks hang up on a link that
 * does not ask them to authenticate - measured in an emulator, 2026-12-11),
 * but the answer is accepted whatever key produced it. Without the option the
 * plugin changes nothing: the hook is only installed when the option is seen,
 * so pppd verifies against chap-secrets exactly as before.
 *
 * SECURITY: with the option on, anyone who can call the modem gets online
 * through this machine. It is meant only for a line no one else can call,
 * such as a telephone line simulator. randnetpi3 adds the option only when
 * `accept_any_key = yes` is set in its config, and warns at start-up.
 *
 * Note: the hook does not re-run pppd's secret lookup, so pppd does not load
 * the peer's allowed-address list and would otherwise refuse the peer's IP
 * ("Peer is not authorized to use remote address ..."). The plugin therefore
 * also installs allowed_address_hook to authorize any address. Verified with
 * real pppd 2.4.9 and 2.5.2, with a console that proposes its own address
 * (tests/pppd_plugin_test.sh).
 *
 * Builds against both pppd 2.4.x (chap-new.h, add_options) and pppd 2.5.x
 * (chap.h, ppp_add_options). Build it on the machine that runs pppd, so the
 * version stamp matches:
 *
 *   cc -O2 -fPIC -shared -o randnet_anykey.so randnet_anykey.c
 *
 * pppd refuses a plugin whose pppd_version does not equal its own.
 */

#include <stdio.h>
#include <string.h>

#include <pppd/pppd.h>

/* chap.h exists only in 2.5.x; 2.4.x has chap-new.h. This is the version
 * discriminator for everything that moved between the two. */
#if defined(__has_include)
#  if __has_include(<pppd/chap.h>)
#    define RANDNET_PPPD_25 1
#  endif
#endif

#ifdef RANDNET_PPPD_25
#  include <pppd/chap.h>
#  include <pppd/options.h>
#  include <pppd/pppdconf.h>
#  define RANDNET_VERSION   PPPD_VERSION
#  define RANDNET_ADD_OPTS  ppp_add_options
#else
#  include <pppd/chap-new.h>
#  include <pppd/patchlevel.h>
#  define RANDNET_VERSION   VERSION
#  define RANDNET_ADD_OPTS  add_options
#endif

/* pppd checks this against its own version string when it loads the plugin,
 * and refuses the plugin on a mismatch. Stamped from the headers it is built
 * against, which is why it must be built on the target machine. */
char pppd_version[] = RANDNET_VERSION;

/* Lets the build-time check in install_randnetpi3.py confirm the right .so. */
char randnet_anykey_marker[] = "randnet-accept-any-key";

static int randnet_accept_any = 0;

/*
 * Authorize any IP address the peer ends up with. Because randnet_verify
 * does not run pppd's secret lookup, pppd never loads the peer's allowed
 * address list, so by default it refuses the address ("Peer is not
 * authorized to use remote address ..."). The console proposes/accepts the
 * address the bridge assigns; allow it. allowed_address_hook is consulted by
 * auth_ip_addr before the per-peer list, and a non-negative return decides.
 * The argument type differs between pppd versions (u_int32_t vs uint32_t).
 */
#ifdef RANDNET_PPPD_25
static int
randnet_allow_addr(uint32_t addr)
#else
static int
randnet_allow_addr(u_int32_t addr)
#endif
{
    (void) addr;
    return 1;
}

/*
 * Replaces pppd's CHAP response check. Reached only when the option installed
 * it, so it always accepts. It does not re-derive the key: the response is
 * well-formed (pppd parsed it before calling the hook), and accepting any key
 * is the whole point. Returns 1 (success) and fills the CHAP Success message.
 */
static int
randnet_verify(char *name, char *ourname, int id,
               struct chap_digest_type *digest,
               unsigned char *challenge, unsigned char *response,
               char *message, int message_space)
{
    (void) ourname;
    (void) id;
    (void) digest;
    (void) challenge;
    (void) response;
    warn("randnet-accept-any-key: accepted the console's CHAP response"
         " WITHOUT checking the key (peer name \"%s\")", name ? name : "");
    if (message && message_space > 0)
        snprintf(message, message_space, "Access granted");
    return 1;
}

/*
 * The handler for `randnet-accept-any-key` (an o_special_noarg option, so it
 * runs when the option is parsed, after plugin_init registered it). Installs
 * the verify hook; when the option is absent this never runs and pppd keeps
 * its own chap-secrets verification.
 */
static int
randnet_enable(void)
{
    randnet_accept_any = 1;
    chap_verify_hook = randnet_verify;
    allowed_address_hook = randnet_allow_addr;
    notice("randnet-accept-any-key: ON - any CHAP key will be accepted, and"
           " any peer address authorized. Use only on a line no one else can"
           " call.");
    return 1;
}

static option_t randnet_options[] = {
    { .name = "randnet-accept-any-key",
      .type = o_special_noarg,
      .addr = (void *) randnet_enable,
      .description = "Accept any CHAP key (INSECURE; only for a private line)",
      .flags = 0 },
    { .name = NULL }
};

void
plugin_init(void)
{
    RANDNET_ADD_OPTS(randnet_options);
    info("randnet_anykey plugin loaded (pppd %s);"
         " pass randnet-accept-any-key to enable", RANDNET_VERSION);
}
