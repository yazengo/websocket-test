/*
 * WebSocket Connection Tester with SSL/TLS support using mbedTLS
 * Tests WebSocket connectivity and displays SSL negotiation details
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <time.h>
#include <errno.h>
#include <getopt.h>

#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/error.h"
#include "mbedtls/debug.h"

#define BUFFER_SIZE 4096
#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/* WebSocket frame opcodes */
#define WS_OPCODE_TEXT 0x01
#define WS_OPCODE_BINARY 0x02
#define WS_OPCODE_CLOSE 0x08
#define WS_OPCODE_PING 0x09
#define WS_OPCODE_PONG 0x0A

/* Test configuration */
typedef struct {
    char url[512];
    char host[256];
    char path[256];
    char port[8];
    int use_ssl;
    int timeout;
    int wait_time;
} ws_config_t;

/* SSL/TLS context */
typedef struct {
    mbedtls_net_context server_fd;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
} ssl_context_t;

/* Function prototypes */
int parse_url(const char *url, ws_config_t *config);
int create_tcp_connection(const char *host, const char *port);
int websocket_handshake(int sockfd, const char *host, const char *path, int use_ssl, 
                       mbedtls_ssl_context *ssl);
int websocket_send_ping(int sockfd, int use_ssl, mbedtls_ssl_context *ssl);
int websocket_recv_pong(int sockfd, int use_ssl, mbedtls_ssl_context *ssl, int timeout);
void websocket_send_close(int sockfd, int use_ssl, mbedtls_ssl_context *ssl);
void generate_websocket_key(char *key);
void base64_encode(const unsigned char *input, size_t len, char *output);
void print_ssl_info(mbedtls_ssl_context *ssl);
void print_usage(const char *program);

/* Parse WebSocket URL */
int parse_url(const char *url, ws_config_t *config) {
    const char *ptr = url;
    
    /* Check protocol */
    if (strncmp(ptr, "wss://", 6) == 0) {
        config->use_ssl = 1;
        ptr += 6;
        strcpy(config->port, "443");
    } else if (strncmp(ptr, "ws://", 5) == 0) {
        config->use_ssl = 0;
        ptr += 5;
        strcpy(config->port, "80");
    } else {
        fprintf(stderr, "Error: URL must start with ws:// or wss://\n");
        return -1;
    }
    
    /* Extract host and path */
    const char *slash = strchr(ptr, '/');
    const char *colon = strchr(ptr, ':');
    
    if (colon && (!slash || colon < slash)) {
        /* Port specified */
        size_t host_len = colon - ptr;
        strncpy(config->host, ptr, host_len);
        config->host[host_len] = '\0';
        
        ptr = colon + 1;
        const char *end = slash ? slash : ptr + strlen(ptr);
        size_t port_len = end - ptr;
        strncpy(config->port, ptr, port_len);
        config->port[port_len] = '\0';
        
        ptr = end;
    } else if (slash) {
        /* No port, has path */
        size_t host_len = slash - ptr;
        strncpy(config->host, ptr, host_len);
        config->host[host_len] = '\0';
        ptr = slash;
    } else {
        /* No port, no path */
        strcpy(config->host, ptr);
        ptr += strlen(ptr);
    }
    
    /* Extract path */
    if (*ptr == '\0') {
        strcpy(config->path, "/");
    } else {
        strcpy(config->path, ptr);
    }
    
    return 0;
}

/* Create TCP connection */
int create_tcp_connection(const char *host, const char *port) {
    struct addrinfo hints, *servinfo, *p;
    int sockfd;
    int rv;
    
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    
    if ((rv = getaddrinfo(host, port, &hints, &servinfo)) != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rv));
        return -1;
    }
    
    /* Loop through results and connect to the first one we can */
    for (p = servinfo; p != NULL; p = p->ai_next) {
        if ((sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) == -1) {
            continue;
        }
        
        if (connect(sockfd, p->ai_addr, p->ai_addrlen) == -1) {
            close(sockfd);
            continue;
        }
        
        break;
    }
    
    if (p == NULL) {
        fprintf(stderr, "Failed to connect to %s:%s\n", host, port);
        freeaddrinfo(servinfo);
        return -1;
    }
    
    freeaddrinfo(servinfo);
    return sockfd;
}

/* Generate random WebSocket key */
void generate_websocket_key(char *key) {
    unsigned char random_bytes[16];
    for (int i = 0; i < 16; i++) {
        random_bytes[i] = rand() % 256;
    }
    base64_encode(random_bytes, 16, key);
}

/* Base64 encoding */
static const char base64_chars[] = 
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void base64_encode(const unsigned char *input, size_t len, char *output) {
    int i = 0, j = 0;
    unsigned char char_array_3[3];
    unsigned char char_array_4[4];
    
    while (len--) {
        char_array_3[i++] = *(input++);
        if (i == 3) {
            char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
            char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
            char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
            char_array_4[3] = char_array_3[2] & 0x3f;
            
            for (i = 0; i < 4; i++)
                output[j++] = base64_chars[char_array_4[i]];
            i = 0;
        }
    }
    
    if (i) {
        for (int k = i; k < 3; k++)
            char_array_3[k] = '\0';
        
        char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
        char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
        char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
        
        for (int k = 0; k < i + 1; k++)
            output[j++] = base64_chars[char_array_4[k]];
        
        while (i++ < 3)
            output[j++] = '=';
    }
    
    output[j] = '\0';
}

/* WebSocket handshake */
int websocket_handshake(int sockfd, const char *host, const char *path, int use_ssl,
                       mbedtls_ssl_context *ssl) {
    char request[BUFFER_SIZE];
    char response[BUFFER_SIZE];
    char ws_key[32];
    int ret;
    
    generate_websocket_key(ws_key);
    
    /* Build WebSocket handshake request */
    snprintf(request, sizeof(request),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n",
        path, host, ws_key);
    
    /* Send handshake */
    if (use_ssl) {
        ret = mbedtls_ssl_write(ssl, (unsigned char *)request, strlen(request));
    } else {
        ret = write(sockfd, request, strlen(request));
    }
    
    if (ret < 0) {
        fprintf(stderr, "Failed to send handshake\n");
        return -1;
    }
    
    /* Receive response */
    memset(response, 0, sizeof(response));
    if (use_ssl) {
        ret = mbedtls_ssl_read(ssl, (unsigned char *)response, sizeof(response) - 1);
    } else {
        ret = read(sockfd, response, sizeof(response) - 1);
    }
    
    if (ret < 0) {
        fprintf(stderr, "Failed to receive handshake response\n");
        return -1;
    }
    
    /* Check for 101 Switching Protocols */
    if (strstr(response, "101") == NULL || strstr(response, "Switching Protocols") == NULL) {
        fprintf(stderr, "WebSocket handshake failed\n");
        fprintf(stderr, "Response: %s\n", response);
        return -1;
    }
    
    return 0;
}

/* Send WebSocket ping frame */
int websocket_send_ping(int sockfd, int use_ssl, mbedtls_ssl_context *ssl) {
    unsigned char frame[6];
    unsigned char mask[4];
    int ret;
    
    /* Generate random mask */
    for (int i = 0; i < 4; i++) {
        mask[i] = rand() % 256;
    }
    
    /* Build ping frame: FIN=1, OPCODE=0x09, MASK=1, LEN=0 */
    frame[0] = 0x80 | WS_OPCODE_PING;  /* FIN + OPCODE */
    frame[1] = 0x80;  /* MASK + payload length 0 */
    memcpy(frame + 2, mask, 4);
    
    if (use_ssl) {
        ret = mbedtls_ssl_write(ssl, frame, 6);
    } else {
        ret = write(sockfd, frame, 6);
    }
    
    return ret > 0 ? 0 : -1;
}

/* Receive WebSocket pong frame */
int websocket_recv_pong(int sockfd, int use_ssl, mbedtls_ssl_context *ssl, int timeout) {
    unsigned char buffer[BUFFER_SIZE];
    int ret;
    struct timeval tv;
    
    /* Set receive timeout */
    tv.tv_sec = timeout;
    tv.tv_usec = 0;
    if (!use_ssl) {
        setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);
    }
    
    if (use_ssl) {
        mbedtls_ssl_conf_read_timeout((mbedtls_ssl_config *)ssl->conf, timeout * 1000);
        ret = mbedtls_ssl_read(ssl, buffer, sizeof(buffer));
    } else {
        ret = read(sockfd, buffer, sizeof(buffer));
    }
    
    if (ret < 0) {
        return -1;
    }
    
    /* Check if it's a pong frame */
    if ((buffer[0] & 0x0F) == WS_OPCODE_PONG) {
        return 0;
    }
    
    return -1;
}

/* Send WebSocket close frame */
void websocket_send_close(int sockfd, int use_ssl, mbedtls_ssl_context *ssl) {
    unsigned char frame[6];
    unsigned char mask[4];
    int ret;
    
    /* Generate random mask */
    for (int i = 0; i < 4; i++) {
        mask[i] = rand() % 256;
    }
    
    /* Build close frame */
    frame[0] = 0x80 | WS_OPCODE_CLOSE;
    frame[1] = 0x80;  /* MASK + payload length 0 */
    memcpy(frame + 2, mask, 4);
    
    if (use_ssl) {
        ret = mbedtls_ssl_write(ssl, frame, 6);
    } else {
        ret = write(sockfd, frame, 6);
    }
    
    (void)ret;  /* Intentionally ignore return value */
}

/* Print SSL/TLS information */
void print_ssl_info(mbedtls_ssl_context *ssl) {
    const char *version = mbedtls_ssl_get_version(ssl);
    const char *ciphersuite = mbedtls_ssl_get_ciphersuite(ssl);
    const mbedtls_x509_crt *cert = mbedtls_ssl_get_peer_cert(ssl);
    
    printf("\n");
    printf("════════════════════════SSL/TLS Information════════════════════════\n");
    printf("\n  Protocol Version: %s\n", version);
    printf("\n  Cipher Suite: %s\n", ciphersuite);
    
    if (cert != NULL) {
        char buf[1024];
        printf("\n  ═══════════════════Certificate Information═══════════════════\n");
        
        printf("\n    Subject:\n");
        mbedtls_x509_dn_gets(buf, sizeof(buf), &cert->subject);
        printf("      %s\n", buf);
        
        printf("\n    Issuer:\n");
        mbedtls_x509_dn_gets(buf, sizeof(buf), &cert->issuer);
        printf("      %s\n", buf);
        
        printf("\n    Valid From: ");
        printf("%04d-%02d-%02d %02d:%02d:%02d\n",
               cert->valid_from.year, cert->valid_from.mon, cert->valid_from.day,
               cert->valid_from.hour, cert->valid_from.min, cert->valid_from.sec);
        
        printf("    Valid Until: ");
        printf("%04d-%02d-%02d %02d:%02d:%02d\n",
               cert->valid_to.year, cert->valid_to.mon, cert->valid_to.day,
               cert->valid_to.hour, cert->valid_to.min, cert->valid_to.sec);
    }
}

/* Print usage */
void print_usage(const char *program) {
    printf("Usage: %s [OPTIONS] <url>\n\n", program);
    printf("Test WebSocket connection and display SSL/TLS information\n\n");
    printf("Arguments:\n");
    printf("  url                   WebSocket URL (ws:// or wss://)\n\n");
    printf("Options:\n");
    printf("  -t <seconds>          Connection timeout in seconds (default: 10)\n");
    printf("  -w <seconds>          Wait time after ping before closing (default: 5)\n");
    printf("  -h                    Show this help message\n\n");
    printf("Examples:\n");
    printf("  %s wss://echo.websocket.org\n", program);
    printf("  %s ws://localhost:8080\n", program);
    printf("  %s wss://example.com/ws -t 20 -w 10\n", program);
}

int main(int argc, char *argv[]) {
    ws_config_t config = {0};
    config.timeout = 10;
    config.wait_time = 5;
    
    int opt;
    char *url = NULL;
    
    /* Parse command line arguments */
    while ((opt = getopt(argc, argv, "t:w:h")) != -1) {
        switch (opt) {
            case 't':
                config.timeout = atoi(optarg);
                break;
            case 'w':
                config.wait_time = atoi(optarg);
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }
    
    if (optind >= argc) {
        fprintf(stderr, "Error: URL is required\n\n");
        print_usage(argv[0]);
        return 1;
    }
    
    url = argv[optind];
    strncpy(config.url, url, sizeof(config.url) - 1);
    
    /* Parse URL */
    if (parse_url(url, &config) != 0) {
        return 1;
    }
    
    printf("\n============================================================\n");
    printf("WebSocket Connection Test Results\n");
    printf("============================================================\n");
    printf("\nURL: %s\n", config.url);
    
    srand(time(NULL));
    
    int sockfd = -1;
    ssl_context_t ssl_ctx = {0};
    int connected = 0;
    struct timespec start, end;
    double rtt_ms = 0;
    
    /* Initialize SSL/TLS if needed */
    if (config.use_ssl) {
        mbedtls_net_init(&ssl_ctx.server_fd);
        mbedtls_ssl_init(&ssl_ctx.ssl);
        mbedtls_ssl_config_init(&ssl_ctx.conf);
        mbedtls_x509_crt_init(&ssl_ctx.cacert);
        mbedtls_ctr_drbg_init(&ssl_ctx.ctr_drbg);
        mbedtls_entropy_init(&ssl_ctx.entropy);
        
        /* Seed the RNG */
        const char *pers = "websocket_client";
        int ret = mbedtls_ctr_drbg_seed(&ssl_ctx.ctr_drbg, mbedtls_entropy_func,
                                        &ssl_ctx.entropy, (const unsigned char *)pers,
                                        strlen(pers));
        if (ret != 0) {
            fprintf(stderr, "Failed to seed RNG: -0x%x\n", -ret);
            goto cleanup;
        }
        
        /* Setup SSL/TLS */
        ret = mbedtls_ssl_config_defaults(&ssl_ctx.conf,
                                          MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
        if (ret != 0) {
            fprintf(stderr, "Failed to set SSL defaults: -0x%x\n", -ret);
            goto cleanup;
        }
        
        mbedtls_ssl_conf_authmode(&ssl_ctx.conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_ca_chain(&ssl_ctx.conf, &ssl_ctx.cacert, NULL);
        mbedtls_ssl_conf_rng(&ssl_ctx.conf, mbedtls_ctr_drbg_random, &ssl_ctx.ctr_drbg);
        
        ret = mbedtls_ssl_setup(&ssl_ctx.ssl, &ssl_ctx.conf);
        if (ret != 0) {
            fprintf(stderr, "Failed to setup SSL: -0x%x\n", -ret);
            goto cleanup;
        }
        
        ret = mbedtls_ssl_set_hostname(&ssl_ctx.ssl, config.host);
        if (ret != 0) {
            fprintf(stderr, "Failed to set hostname: -0x%x\n", -ret);
            goto cleanup;
        }
        
        /* Connect */
        ret = mbedtls_net_connect(&ssl_ctx.server_fd, config.host, config.port,
                                  MBEDTLS_NET_PROTO_TCP);
        if (ret != 0) {
            fprintf(stderr, "Failed to connect: -0x%x\n", -ret);
            goto cleanup;
        }
        
        mbedtls_ssl_set_bio(&ssl_ctx.ssl, &ssl_ctx.server_fd,
                           mbedtls_net_send, mbedtls_net_recv, NULL);
        
        /* Perform SSL/TLS handshake */
        while ((ret = mbedtls_ssl_handshake(&ssl_ctx.ssl)) != 0) {
            if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                fprintf(stderr, "SSL handshake failed: -0x%x\n", -ret);
                goto cleanup;
            }
        }
        
        /* Verify certificate */
        uint32_t flags = mbedtls_ssl_get_verify_result(&ssl_ctx.ssl);
        if (flags != 0 && flags != MBEDTLS_X509_BADCERT_CN_MISMATCH) {
            char vrfy_buf[512];
            mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf), "  ! ", flags);
            fprintf(stderr, "Certificate verification failed:\n%s\n", vrfy_buf);
        }
        
        sockfd = ssl_ctx.server_fd.fd;
    } else {
        /* Plain TCP connection */
        sockfd = create_tcp_connection(config.host, config.port);
        if (sockfd < 0) {
            fprintf(stderr, "Connection failed\n");
            goto cleanup;
        }
    }
    
    /* WebSocket handshake */
    if (websocket_handshake(sockfd, config.host, config.path, config.use_ssl,
                           &ssl_ctx.ssl) != 0) {
        fprintf(stderr, "WebSocket handshake failed\n");
        goto cleanup;
    }
    
    connected = 1;
    printf("Connected: ✓ Yes\n");
    
    /* Send ping and measure RTT */
    clock_gettime(CLOCK_MONOTONIC, &start);
    if (websocket_send_ping(sockfd, config.use_ssl, &ssl_ctx.ssl) != 0) {
        fprintf(stderr, "Failed to send ping\n");
        goto cleanup;
    }
    
    if (websocket_recv_pong(sockfd, config.use_ssl, &ssl_ctx.ssl, 5) != 0) {
        fprintf(stderr, "Failed to receive pong\n");
    } else {
        clock_gettime(CLOCK_MONOTONIC, &end);
        rtt_ms = (end.tv_sec - start.tv_sec) * 1000.0 + 
                 (end.tv_nsec - start.tv_nsec) / 1000000.0;
        printf("Ping Test: ✓ Successful (RTT: %.2fms)\n", rtt_ms);
    }
    
    /* Print SSL information */
    if (config.use_ssl) {
        print_ssl_info(&ssl_ctx.ssl);
    }
    
    /* Wait before closing */
    printf("\n⏳ Waiting %d seconds before closing connection...\n", config.wait_time);
    sleep(config.wait_time);
    printf("⏱️  Wait time elapsed, closing connection.\n");
    
    /* Send close frame */
    websocket_send_close(sockfd, config.use_ssl, &ssl_ctx.ssl);
    
cleanup:
    printf("\n============================================================\n\n");
    
    /* Cleanup */
    if (config.use_ssl) {
        mbedtls_ssl_close_notify(&ssl_ctx.ssl);
        mbedtls_net_free(&ssl_ctx.server_fd);
        mbedtls_x509_crt_free(&ssl_ctx.cacert);
        mbedtls_ssl_free(&ssl_ctx.ssl);
        mbedtls_ssl_config_free(&ssl_ctx.conf);
        mbedtls_ctr_drbg_free(&ssl_ctx.ctr_drbg);
        mbedtls_entropy_free(&ssl_ctx.entropy);
    } else if (sockfd >= 0) {
        close(sockfd);
    }
    
    return connected ? 0 : 1;
}

