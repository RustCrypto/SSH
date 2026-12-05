/*
 * Regenerate the interoperability fixture using the OpenSSH portable 10.6p2 release.
 * From its source directory on Linux with a GNU-compatible linker:
 *
 *   ./configure --without-openssl --without-zlib
 *   make libssh.a openbsd-compat/libopenbsd-compat.a ssh-sk-client.o ssh-pkcs11-client.o
 *   cc -I. -Iopenbsd-compat -DHAVE_CONFIG_H -D_GNU_SOURCE \
 *      /path/to/openssh-mlkem768x25519.c -Wl,--wrap=arc4random_buf \
 *      ssh-sk-client.o ssh-pkcs11-client.o libssh.a openbsd-compat/libopenbsd-compat.a -o fixture
 *   ./fixture > /path/to/openssh-mlkem768x25519.bin
 */
#include "kexgen.c" /* kex_gen_hash() is private to this translation unit. */
#include "chacha.h"
#include <assert.h>

/* Fixed ChaCha20 streams let Rust replay either side of this OpenSSH exchange. */
static unsigned char coins[96];
static size_t pos, end;

static void
seed(unsigned char role, size_t len)
{
	struct chacha_ctx ctx;
	unsigned char key[32], iv[8] = {0}, zeros[sizeof(coins)] = {0};

	memset(key, role, sizeof(key));
	chacha_keysetup(&ctx, key, 256);
	chacha_ivsetup(&ctx, iv, NULL);
	chacha_encrypt_bytes(&ctx, zeros, coins, len);
	pos = 0;
	end = len;
}

void
__wrap_arc4random_buf(void *out, size_t len)
{
	assert(len <= end - pos);
	memcpy(out, coins + pos, len);
	pos += len;
}

static void
check(int r)
{
	if (r != 0) {
		fprintf(stderr, "%s\n", ssh_err(r));
		exit(1);
	}
}

int
main(void)
{
	struct kex client = {0}, server = {0};
	struct sshbuf *vc = sshbuf_new(), *vs = sshbuf_new(), *ks = sshbuf_new();
	struct sshbuf *ic = sshbuf_new(), *is = sshbuf_new(), *out = sshbuf_new();
	struct sshbuf *reply, *client_k, *server_k;
	unsigned char host_key[32], h[32];
	size_t hlen = sizeof(h);
	char *proposal[PROPOSAL_MAX] = {
		"mlkem768x25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""
	};

	client.hash_alg = server.hash_alg = SSH_DIGEST_SHA256;
	seed('C', 96);
	check(kex_kem_mlkem768x25519_keypair(&client));
	assert(pos == end);
	seed('S', 64);
	check(kex_kem_mlkem768x25519_enc(&server, client.client_pub, &reply, &server_k));
	assert(pos == end);
	check(kex_kem_mlkem768x25519_dec(&client, reply, &client_k));
	assert(sshbuf_len(client_k) == sshbuf_len(server_k));
	assert(memcmp(sshbuf_ptr(client_k), sshbuf_ptr(server_k), sshbuf_len(client_k)) == 0);

	check(sshbuf_putf(vc, "SSH-2.0-OpenSSH_fixture_client"));
	check(sshbuf_putf(vs, "SSH-2.0-OpenSSH_fixture_server"));
	check(kex_prop2buf(ic, proposal));
	check(kex_prop2buf(is, proposal));
	memset(sshbuf_mutable_ptr(ic), 0xc1, KEX_COOKIE_LEN);
	memset(sshbuf_mutable_ptr(is), 0x53, KEX_COOKIE_LEN);
	memset(host_key, 0x66, sizeof(host_key)); /* Ed25519 base point */
	host_key[0] = 0x58;
	check(sshbuf_put_cstring(ks, "ssh-ed25519"));
	check(sshbuf_put_string(ks, host_key, sizeof(host_key)));
	check(kex_gen_hash(client.hash_alg, vc, vs, ic, is, ks, client.client_pub,
	    reply, client_k, h, &hlen));

	/* OpenSSH's internal KEXINIT buffers omit the message number. */
	check(sshbuf_put_stringb(out, vc));
	check(sshbuf_put_stringb(out, vs));
	for (size_t i = 0; i < 2; i++) {
		struct sshbuf *b = i == 0 ? ic : is;
		check(sshbuf_put_u32(out, sshbuf_len(b) + 1));
		check(sshbuf_put_u8(out, SSH2_MSG_KEXINIT));
		check(sshbuf_putb(out, b));
	}
	check(sshbuf_put_stringb(out, ks));
	check(sshbuf_put_stringb(out, client.client_pub));
	check(sshbuf_put_stringb(out, reply));
	check(sshbuf_putb(out, client_k)); /* already an SSH string */
	check(sshbuf_put_string(out, h, hlen));
	return fwrite(sshbuf_ptr(out), 1, sshbuf_len(out), stdout) == sshbuf_len(out) ? 0 : 1;
}
