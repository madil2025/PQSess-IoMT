/*
 * Phase 17: Native TLS 1.3 Benchmark
 *
 * OpenSSL 3.5
 *
 * Measures:
 * - Full TLS 1.3 authentication
 * - TLS 1.3 PSK resumption with fresh key exchange
 * - TLS 1.3 PSK-only resumption
 * - X25519 and X25519MLKEM768
 *
 * Checks:
 * - Successful session reuse
 * - Negotiated TLS group
 * - Resumable session tickets
 * - ServerHello key_share extension
 *
 * Uses in-memory BIO connections.
 * Does not measure TCP or network latency.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define MAX_STEPS 10000

static int psk_only_mode = 0;
static int serverhello_keyshare = -1;


static double now_ms(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);

    return
        (double)t.tv_sec * 1000.0 +
        (double)t.tv_nsec / 1000000.0;
}


static unsigned int read_u16(
    const unsigned char *p
)
{
    return
        ((unsigned int)p[0] << 8) |
        (unsigned int)p[1];
}


/*
 * Examine the ServerHello extensions.
 *
 * Extension 0x0033 is key_share.
 */
static void inspect_serverhello(
    int write_p,
    int version,
    int content_type,
    const void *buffer,
    size_t length,
    SSL *ssl,
    void *arg
)
{
    (void)version;
    (void)arg;

    if (!write_p ||
        !SSL_is_server(ssl) ||
        content_type != SSL3_RT_HANDSHAKE)
        return;

    const unsigned char *p = buffer;

    if (length < 4 || p[0] != SSL3_MT_SERVER_HELLO)
        return;

    size_t message_length =
        ((size_t)p[1] << 16) |
        ((size_t)p[2] << 8) |
        (size_t)p[3];

    if (message_length + 4 > length)
        return;

    size_t end = message_length + 4;

    /*
     * Handshake header: 4
     * Legacy version: 2
     * Random: 32
     */
    size_t pos = 4 + 2 + 32;

    if (pos + 1 > end)
        return;

    size_t session_id_length = p[pos++];

    if (pos + session_id_length + 5 > end)
        return;

    pos += session_id_length;

    /*
     * Cipher suite: 2
     * Compression method: 1
     */
    pos += 3;

    size_t extensions_length = read_u16(p + pos);
    pos += 2;

    if (pos + extensions_length > end)
        return;

    size_t extensions_end = pos + extensions_length;

    serverhello_keyshare = 0;

    while (pos + 4 <= extensions_end)
    {
        unsigned int extension_type =
            read_u16(p + pos);

        unsigned int extension_length =
            read_u16(p + pos + 2);

        pos += 4;

        if (pos + extension_length > extensions_end)
        {
            serverhello_keyshare = -1;
            return;
        }

        if (extension_type == 0x0033)
            serverhello_keyshare = 1;

        pos += extension_length;
    }

    if (pos != extensions_end)
        serverhello_keyshare = -1;
}


static int advance(SSL *ssl)
{
    int result = SSL_do_handshake(ssl);

    if (result == 1)
        return 1;

    int error = SSL_get_error(ssl, result);

    if (error == SSL_ERROR_WANT_READ ||
        error == SSL_ERROR_WANT_WRITE)
        return 0;

    ERR_print_errors_fp(stderr);
    return -1;
}


static int complete_handshake(
    SSL *client,
    SSL *server
)
{
    for (int step = 0; step < MAX_STEPS; step++)
    {
        if (!SSL_is_init_finished(client))
        {
            if (advance(client) < 0)
                return 0;
        }

        if (!SSL_is_init_finished(server))
        {
            if (advance(server) < 0)
                return 0;
        }

        if (SSL_is_init_finished(client) &&
            SSL_is_init_finished(server))
            return 1;
    }

    fprintf(stderr, "Handshake timeout\n");
    return 0;
}


static int receive_ticket(
    SSL *client,
    SSL *server
)
{
    const char message = 'X';
    char received = 0;

    if (SSL_write(server, &message, 1) != 1)
    {
        fprintf(stderr, "Server write failed\n");
        return 0;
    }

    for (int step = 0; step < MAX_STEPS; step++)
    {
        int count = SSL_read(client, &received, 1);

        if (count == 1)
            return received == message;

        int error = SSL_get_error(client, count);

        if (error != SSL_ERROR_WANT_READ &&
            error != SSL_ERROR_WANT_WRITE)
        {
            ERR_print_errors_fp(stderr);
            return 0;
        }
    }

    fprintf(stderr, "Ticket reception timeout\n");
    return 0;
}


static int complete_shutdown(
    SSL *client,
    SSL *server
)
{
    int client_result = SSL_shutdown(client);

    if (client_result < 0)
        return 0;

    int server_result = SSL_shutdown(server);

    if (server_result < 0)
        return 0;

    if (client_result == 0)
        client_result = SSL_shutdown(client);

    if (server_result == 0)
        server_result = SSL_shutdown(server);

    return
        client_result == 1 &&
        server_result == 1;
}


static SSL_CTX *make_context(
    int server,
    const char *group,
    const char *cert,
    const char *key
)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());

    if (!ctx)
        return NULL;

    if (!SSL_CTX_set_min_proto_version(
            ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(
            ctx, TLS1_3_VERSION))
        goto error;

    if (!SSL_CTX_set1_groups_list(ctx, group))
        goto error;

    if (psk_only_mode)
    {
        SSL_CTX_set_options(
            ctx,
            SSL_OP_ALLOW_NO_DHE_KEX
        );

        if (server)
        {
            SSL_CTX_set_options(
                ctx,
                SSL_OP_PREFER_NO_DHE_KEX
            );
        }
    }

    if (server)
    {
        if (SSL_CTX_use_certificate_file(
                ctx,
                cert,
                SSL_FILETYPE_PEM) != 1)
            goto error;

        if (SSL_CTX_use_PrivateKey_file(
                ctx,
                key,
                SSL_FILETYPE_PEM) != 1)
            goto error;

        if (SSL_CTX_check_private_key(ctx) != 1)
            goto error;

        SSL_CTX_set_num_tickets(ctx, 2);

        SSL_CTX_set_session_cache_mode(
            ctx,
            SSL_SESS_CACHE_SERVER
        );

        const unsigned char session_context[] =
            "pqsess-tls-benchmark";

        if (SSL_CTX_set_session_id_context(
                ctx,
                session_context,
                sizeof(session_context) - 1) != 1)
            goto error;

        SSL_CTX_set_msg_callback(
            ctx,
            inspect_serverhello
        );
    }
    else
    {
        SSL_CTX_set_verify(
            ctx,
            SSL_VERIFY_NONE,
            NULL
        );

        SSL_CTX_set_session_cache_mode(
            ctx,
            SSL_SESS_CACHE_CLIENT
        );
    }

    return ctx;

error:
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return NULL;
}


static int run_connection(
    SSL_CTX *client_ctx,
    SSL_CTX *server_ctx,
    SSL_SESSION *previous,
    const char *expected_group,
    double *latency,
    int *reused,
    SSL_SESSION **new_session
)
{
    SSL *client = SSL_new(client_ctx);
    SSL *server = SSL_new(server_ctx);

    BIO *client_bio = NULL;
    BIO *server_bio = NULL;

    int success = 0;

    *new_session = NULL;
    *reused = 0;
    *latency = 0.0;

    if (!client || !server)
        goto cleanup;

    if (!BIO_new_bio_pair(
            &client_bio, 0,
            &server_bio, 0))
        goto cleanup;

    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);

    client_bio = NULL;
    server_bio = NULL;

    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    if (previous)
    {
        if (!SSL_SESSION_is_resumable(previous))
        {
            fprintf(
                stderr,
                "Previous session is not resumable\n"
            );
            goto cleanup;
        }

        if (!SSL_set_session(client, previous))
            goto cleanup;
    }

    serverhello_keyshare = -1;

    double start = now_ms();

    if (!complete_handshake(client, server))
        goto cleanup;

    *latency = now_ms() - start;
    *reused = SSL_session_reused(client);

    const char *group =
        SSL_get0_group_name(client);

    /*
     * Verify the selected group for the
     * initial and fresh-exchange handshakes.
     */
    if ((!psk_only_mode || !previous) &&
        (!group ||
         strcasecmp(group, expected_group) != 0))
    {
        fprintf(
            stderr,
            "Unexpected negotiated group: %s\n",
            group ? group : "(none)"
        );
        goto cleanup;
    }

    /*
     * Every full handshake uses key_share.
     * Normal resumption also uses key_share.
     * PSK-only resumption must omit it.
     */
    int expected_keyshare =
        (psk_only_mode && previous) ? 0 : 1;

    if (serverhello_keyshare != expected_keyshare)
    {
        fprintf(
            stderr,
            "Unexpected ServerHello key_share: "
            "observed=%d expected=%d "
            "resumed=%d\n",
            serverhello_keyshare,
            expected_keyshare,
            *reused
        );
        goto cleanup;
    }

    if (!receive_ticket(client, server))
    {
        fprintf(
            stderr,
            "TLS ticket delivery failed\n"
        );
        goto cleanup;
    }

    *new_session = SSL_get1_session(client);

    if (!*new_session ||
        !SSL_SESSION_has_ticket(*new_session))
    {
        fprintf(
            stderr,
            "No resumable TLS ticket\n"
        );
        goto cleanup;
    }

    if (!complete_shutdown(client, server))
    {
        fprintf(
            stderr,
            "TLS shutdown failed\n"
        );
        goto cleanup;
    }

    if (!SSL_SESSION_is_resumable(*new_session))
    {
        fprintf(
            stderr,
            "Session ticket is not resumable\n"
        );
        goto cleanup;
    }

    success = 1;

cleanup:
    if (!success && *new_session)
    {
        SSL_SESSION_free(*new_session);
        *new_session = NULL;
    }

    BIO_free(client_bio);
    BIO_free(server_bio);

    SSL_free(client);
    SSL_free(server);

    return success;
}


static int benchmark(
    const char *suite,
    const char *group,
    const char *cert,
    const char *key,
    int repeats,
    FILE *output
)
{
    SSL_CTX *client_ctx = make_context(
        0, group, cert, key
    );

    SSL_CTX *server_ctx = make_context(
        1, group, cert, key
    );

    if (!client_ctx || !server_ctx)
    {
        SSL_CTX_free(client_ctx);
        SSL_CTX_free(server_ctx);
        return 0;
    }

    SSL_SESSION *ticket = NULL;

    double latency = 0.0;
    int reused = 0;

    if (!run_connection(
            client_ctx,
            server_ctx,
            NULL,
            group,
            &latency,
            &reused,
            &ticket))
        goto error;

    if (reused ||
        !SSL_SESSION_is_resumable(ticket))
    {
        fprintf(
            stderr,
            "Initial session validation failed\n"
        );
        goto error;
    }

    double full_sum = 0.0;
    double resume_sum = 0.0;

    for (int trial = 1; trial <= repeats; trial++)
    {
        SSL_SESSION *unused = NULL;

        if (!run_connection(
                client_ctx,
                server_ctx,
                NULL,
                group,
                &latency,
                &reused,
                &unused))
            goto error;

        if (reused)
        {
            fprintf(
                stderr,
                "Full handshake unexpectedly resumed\n"
            );
            SSL_SESSION_free(unused);
            goto error;
        }

        full_sum += latency;

        fprintf(
            output,
            "%s,full,%d,%.9f,%d\n",
            suite,
            trial,
            latency,
            reused
        );

        SSL_SESSION_free(unused);

        SSL_SESSION *next_ticket = NULL;

        if (!run_connection(
                client_ctx,
                server_ctx,
                ticket,
                group,
                &latency,
                &reused,
                &next_ticket))
            goto error;

        if (!reused)
        {
            fprintf(
                stderr,
                "Expected resumption did not occur\n"
            );
            SSL_SESSION_free(next_ticket);
            goto error;
        }

        resume_sum += latency;

        fprintf(
            output,
            "%s,resumption,%d,%.9f,%d\n",
            suite,
            trial,
            latency,
            reused
        );

        SSL_SESSION_free(ticket);
        ticket = next_ticket;
    }

    printf(
        "%-10s full=%8.3f ms "
        "resumption=%8.3f ms "
        "trials=%d\n",
        suite,
        full_sum / repeats,
        resume_sum / repeats,
        repeats
    );

    SSL_SESSION_free(ticket);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);

    return 1;

error:
    SSL_SESSION_free(ticket);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);

    return 0;
}


int main(int argc, char **argv)
{
    if (argc != 5)
    {
        fprintf(
            stderr,
            "Usage: %s CERT KEY REPEATS OUTPUT.csv\n",
            argv[0]
        );
        return 1;
    }

    const char *cert = argv[1];
    const char *key = argv[2];
    int repeats = atoi(argv[3]);
    const char *output_path = argv[4];

    if (repeats < 1)
        return 1;

    if (OPENSSL_init_ssl(0, NULL) != 1)
        return 1;

    printf(
        "OpenSSL: %s\n",
        OpenSSL_version(OPENSSL_VERSION)
    );

    FILE *output = fopen(output_path, "w");

    if (!output)
    {
        perror("Output file");
        return 1;
    }

    fprintf(
        output,
        "suite,mode,trial,latency_ms,resumed\n"
    );

    printf(
        "\nPHASE 17 NATIVE TLS BENCHMARK\n"
    );
    printf(
        "-----------------------------------------------\n"
    );

    int classical = benchmark(
        "classical",
        "X25519",
        cert,
        key,
        repeats,
        output
    );

    int hybrid = 0;

    if (classical)
    {
        hybrid = benchmark(
            "hybrid",
            "X25519MLKEM768",
            cert,
            key,
            repeats,
            output
        );
    }

    int psk_only = 0;

    if (classical && hybrid)
    {
        psk_only_mode = 1;

        psk_only = benchmark(
            "psk_only",
            "X25519",
            cert,
            key,
            repeats,
            output
        );

        psk_only_mode = 0;
    }

    fclose(output);

    if (!classical || !hybrid || !psk_only)
    {
        fprintf(
            stderr,
            "Benchmark failed validation\n"
        );
        return 1;
    }

    printf(
        "\nSaved: %s\n",
        output_path
    );

    return 0;
}