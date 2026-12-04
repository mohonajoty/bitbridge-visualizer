/*
 * ============================================================================
 *  BitBridge : Smart Data Transmission and Reliability Simulator
 *  Course : Data Communication Lab (CSE 312)  -  Green University of Bangladesh
 * ============================================================================
 *  Modules (as in the project report):
 *    1. Data Input Module        - text / binary input with validation
 *    2. Frame Builder Module     - splits data into frames  [ID|LEN|PAYLOAD|CRC]
 *    3. CRC Module               - CRC-16-CCITT generate + verify
 *    4. Noisy Channel Simulator  - random bit flips with probability p
 *    5. Receiver Module          - checks CRC/format, accepts or rejects frames
 *    6. Stop-and-Wait ARQ Module - ACK / NAK / timeout / retransmission / retry limit
 *    7. Analysis Module          - bit errors, corrupted frames, retransmissions, BER
 *    8. User Interface Module    - menu driven console interface
 *
 *  Build :  gcc -O2 -Wall -Wextra -o bitbridge bitbridge.c
 *  Run   :  ./bitbridge        (Windows:  bitbridge.exe)
 *  Pure standard C (C99). No external library. No network hardware needed.
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <time.h>

/* ----------------------------- Constants --------------------------------- */
#define MAX_DATA      4096              /* max message size in bytes          */
#define MAX_PAYLOAD   128               /* max payload bytes per frame        */
#define HDR_LEN       2                 /* frame id (1) + payload length (1)  */
#define CRC_LEN       2                 /* CRC-16                             */
#define MAX_FRAME     (HDR_LEN + MAX_PAYLOAD + CRC_LEN)
#define CRC_POLY      0x1021u           /* x^16 + x^12 + x^5 + 1 (CCITT)      */
#define CRC_INIT      0xFFFFu
#define LINE_BUF      (MAX_DATA * 8 + 64)

/* ----------------------------- Types ------------------------------------- */
typedef struct {
    double   noise;        /* probability that any single transmitted bit flips */
    double   fb_loss;      /* probability that an ACK/NAK is lost (timeout)     */
    int      payload;      /* payload bytes per frame                           */
    int      max_retries;  /* retransmissions allowed per frame                 */
    int      verbose;      /* print every frame attempt                         */
    uint64_t seed;         /* random seed (for reproducible runs)               */
} Config;

typedef struct {
    long      frames_total;      /* frames the message was split into           */
    long      frames_delivered;  /* frames accepted by the receiver             */
    long      transmissions;     /* every send of a frame (incl. retransmits)   */
    long      retransmissions;   /* transmissions minus first attempts          */
    long      corrupted;         /* transmissions that had >= 1 flipped bit     */
    long      detected;          /* corrupted frames caught by receiver check   */
    long      undetected;        /* corrupted frames accepted (CRC fooled)      */
    long      feedback_lost;     /* ACK/NAK lost -> sender timeout              */
    long      duplicates;        /* duplicate frames discarded by receiver      */
    long long bits_sent;         /* total bits put on the channel               */
    long long bit_errors;        /* total bits flipped by the channel           */
    long long residual_errors;   /* wrong bits in the final delivered message   */
    long long delivered_bits;    /* bits of message delivered to the receiver   */
    int       aborted;           /* 1 if retry limit was exceeded               */
    long      failed_frame;      /* frame number that exhausted retries         */
} Stats;

typedef enum { RX_NEW, RX_DUP, RX_BAD_CRC, RX_BAD_FORMAT } RxResult;

/* ----------------------------- Globals ----------------------------------- */
static uint8_t g_data[MAX_DATA];
static size_t  g_len = 0;
static int     g_is_text = 1;
static int     g_input_too_long = 0;

static uint64_t g_rng = 88172645463325252ULL;
static int g_burst  = 1;   /* burst error length (1 = independent bit errors) */
static int g_window = 4;   /* window size for Go-Back-N / Selective Repeat    */
static int g_rtt    = 4;   /* round-trip delay in frame-time slots            */

/* ========================================================================== */
/*                         Random number generator                            */
/* ========================================================================== */
static uint64_t splitmix64(uint64_t *x)
{
    uint64_t z = (*x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void rng_seed(uint64_t seed)
{
    uint64_t s = seed;
    g_rng = splitmix64(&s);
    if (g_rng == 0) g_rng = 88172645463325252ULL;
}

static double rng_uniform(void)             /* uniform in [0,1) */
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (double)(g_rng >> 11) * (1.0 / 9007199254740992.0);
}

static uint64_t make_time_seed(void)
{
    uint64_t t = (uint64_t)time(NULL);
    uint64_t c = (uint64_t)clock();
    uint64_t s = (t << 20) ^ c ^ 0xA5A5A5A5ULL;
    return s ? s : 12345ULL;
}

/* ========================================================================== */
/*                              CRC Module                                    */
/* ========================================================================== */
static uint16_t crc16(const uint8_t *buf, size_t n)
{
    uint16_t crc = CRC_INIT;
    for (size_t i = 0; i < n; i++) {
        crc ^= (uint16_t)((uint16_t)buf[i] << 8);
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000u) crc = (uint16_t)((crc << 1) ^ CRC_POLY);
            else               crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

/* ========================================================================== */
/*                          Frame Builder Module                              */
/* ========================================================================== */
/* Frame layout:  [ID][LEN][PAYLOAD ... LEN bytes][CRC_HI][CRC_LO]           */
static size_t build_frame(uint8_t id, const uint8_t *payload, size_t plen, uint8_t *out)
{
    out[0] = id;
    out[1] = (uint8_t)plen;
    memcpy(out + HDR_LEN, payload, plen);
    uint16_t c = crc16(out, HDR_LEN + plen);
    out[HDR_LEN + plen]     = (uint8_t)(c >> 8);
    out[HDR_LEN + plen + 1] = (uint8_t)(c & 0xFF);
    return HDR_LEN + plen + CRC_LEN;
}

/* ========================================================================== */
/*                         Noisy Channel Simulator                            */
/* ========================================================================== */
/* Flips each bit independently with probability p. Returns number of flips.  */
static long channel_transmit(uint8_t *frame, size_t n, double p)
{
    long flips = 0;
    if (p <= 0.0) return 0;
    size_t total = n * 8;
    for (size_t k = 0; k < total; k++) {
        if (rng_uniform() < p) {                       /* start of an error event */
            for (int j = 0; j < g_burst && k < total; j++, k++) {
                frame[k >> 3] ^= (uint8_t)(0x80u >> (k & 7));
                flips++;
            }
            k--;
        }
    }
    return flips;
}

/* ========================================================================== */
/*                            Receiver Module                                 */
/* ========================================================================== */
/* Checks a received frame. On a new valid frame the payload is copied to
 * payload_out and *plen_out is set. 'expected' is the receiver's next frame id. */
static RxResult receiver_process(const uint8_t *f, size_t n, uint8_t *expected,
                                 uint8_t *payload_out, size_t *plen_out)
{
    *plen_out = 0;
    if (n < HDR_LEN + CRC_LEN) return RX_BAD_FORMAT;

    uint16_t rx_crc   = (uint16_t)(((uint16_t)f[n - 2] << 8) | f[n - 1]);
    uint16_t calc_crc = crc16(f, n - CRC_LEN);
    if (rx_crc != calc_crc) return RX_BAD_CRC;

    size_t len = f[1];
    if (len != n - HDR_LEN - CRC_LEN) return RX_BAD_FORMAT;

    uint8_t id = f[0];
    if (id == *expected) {
        memcpy(payload_out, f + HDR_LEN, len);
        *plen_out = len;
        (*expected)++;                       /* wraps naturally at 256 */
        return RX_NEW;
    }
    if (id == (uint8_t)(*expected - 1)) return RX_DUP;   /* retransmission of old frame */
    return RX_BAD_FORMAT;
}

/* ========================================================================== */
/*                               Helpers                                      */
/* ========================================================================== */
static int popcount8(uint8_t x)
{
    int c = 0;
    while (x) { c += x & 1; x >>= 1; }
    return c;
}

static void print_hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02X ", b[i]);
}

/* ========================================================================== */
/*                  Stop-and-Wait ARQ + Analysis Module                       */
/* ========================================================================== */
static void run_simulation(const uint8_t *data, size_t len, const Config *cfg,
                           Stats *st, uint8_t *rx, size_t *rx_len, int verbose)
{
    memset(st, 0, sizeof *st);
    *rx_len = 0;

    uint8_t expected = 0;
    size_t  pay      = (size_t)cfg->payload;
    size_t  nframes  = (len + pay - 1) / pay;
    st->frames_total = (long)nframes;

    uint8_t tx[MAX_FRAME], rcv[MAX_FRAME], pl[MAX_PAYLOAD];

    for (size_t i = 0; i < nframes && !st->aborted; i++) {
        size_t off  = i * pay;
        size_t plen = (len - off < pay) ? (len - off) : pay;
        uint8_t id  = (uint8_t)(i & 0xFF);
        size_t flen = build_frame(id, data + off, plen, tx);

        int acked = 0, attempt = 0;
        while (!acked) {
            if (attempt > cfg->max_retries) {        /* retry limit reached */
                st->aborted = 1;
                st->failed_frame = (long)i;
                if (verbose)
                    printf("  [Frame %zu] retry limit (%d) exceeded -> TRANSMISSION ABORTED\n",
                           i, cfg->max_retries);
                break;
            }
            attempt++;
            if (attempt > 1) st->retransmissions++;

            memcpy(rcv, tx, flen);
            long flips = channel_transmit(rcv, flen, cfg->noise);
            st->transmissions++;
            st->bits_sent  += (long long)flen * 8;
            st->bit_errors += flips;
            if (flips > 0) st->corrupted++;

            size_t got = 0;
            RxResult r = receiver_process(rcv, flen, &expected, pl, &got);

            if (r == RX_NEW) {
                memcpy(rx + *rx_len, pl, got);
                *rx_len += got;
                st->frames_delivered++;
                if (flips > 0) st->undetected++;
            } else if (r == RX_DUP) {
                st->duplicates++;
            } else if (flips > 0) {
                st->detected++;
            }

            int positive = (r == RX_NEW || r == RX_DUP);
            int lost = (cfg->fb_loss > 0.0 && rng_uniform() < cfg->fb_loss);

            if (verbose) {
                printf("  [Frame %zu | try %d] TX: ", i, attempt);
                print_hex(tx, flen);
                printf("\n");
                if (flips > 0) {
                    printf("      RX: ");
                    print_hex(rcv, flen);
                    printf("  <-- %ld bit(s) flipped by noise\n", flips);
                }
                printf("      Receiver: ");
                switch (r) {
                    case RX_NEW:        printf("CRC OK, frame accepted");            break;
                    case RX_DUP:        printf("CRC OK, duplicate discarded");       break;
                    case RX_BAD_CRC:    printf("CRC MISMATCH, frame rejected");      break;
                    case RX_BAD_FORMAT: printf("header/format invalid, rejected");   break;
                }
                if (r == RX_NEW && flips > 0) printf("  (!! undetected error)");
                printf("\n");
                if (lost)      printf("      Feedback (%s) LOST -> sender timeout -> retransmit\n",
                                      positive ? "ACK" : "NAK");
                else if (positive) printf("      ACK received -> next frame\n");
                else               printf("      NAK received -> retransmit\n");
            }

            if (lost) { st->feedback_lost++; continue; }
            if (positive) acked = 1;
        }
    }

    /* Compare what the receiver finally delivered with the original message */
    st->delivered_bits = (long long)(*rx_len) * 8;
    size_t cmp = (*rx_len < len) ? *rx_len : len;
    for (size_t i = 0; i < cmp; i++)
        st->residual_errors += popcount8((uint8_t)(rx[i] ^ data[i]));
}

static void print_stats(const Config *cfg, const Stats *st, const uint8_t *rx,
                        size_t rx_len, size_t sent_len)
{
    double ber = st->bits_sent ? (double)st->bit_errors / (double)st->bits_sent : 0.0;
    double eff = st->transmissions ? 100.0 * (double)st->frames_delivered / (double)st->transmissions : 0.0;
    double res = st->delivered_bits ? (double)st->residual_errors / (double)st->delivered_bits : 0.0;
    int intact = (!st->aborted && rx_len == sent_len && st->residual_errors == 0);

    printf("\n==================== TRANSMISSION REPORT ====================\n");
    printf(" Noise probability (per bit)  : %g   (burst length %d)\n", cfg->noise, g_burst);
    printf(" Feedback (ACK/NAK) loss prob.: %g\n", cfg->fb_loss);
    printf(" Payload size / Max retries   : %d bytes / %d\n", cfg->payload, cfg->max_retries);
    printf(" Random seed                  : %llu\n", (unsigned long long)cfg->seed);
    printf("-------------------------------------------------------------\n");
    printf(" Message size                 : %zu bytes (%lld bits)\n", sent_len, (long long)sent_len * 8);
    printf(" Frames in message            : %ld\n", st->frames_total);
    printf(" Frames delivered             : %ld\n", st->frames_delivered);
    printf(" Total transmissions          : %ld\n", st->transmissions);
    printf(" Retransmissions              : %ld\n", st->retransmissions);
    printf(" Corrupted transmissions      : %ld\n", st->corrupted);
    printf("   - detected (rejected)      : %ld\n", st->detected);
    printf("   - undetected (accepted)    : %ld\n", st->undetected);
    printf(" Lost ACK/NAK (timeouts)      : %ld\n", st->feedback_lost);
    printf(" Duplicate frames discarded   : %ld\n", st->duplicates);
    printf(" Total bits sent on channel   : %lld\n", st->bits_sent);
    printf(" Total bit errors             : %lld\n", st->bit_errors);
    printf(" Measured channel BER         : %.6f  (%.3e)\n", ber, ber);
    printf(" Residual BER after ARQ       : %.6f  (%lld wrong bits)\n", res, st->residual_errors);
    printf(" Transmission efficiency      : %.2f %%\n", eff);
    printf("-------------------------------------------------------------\n");
    if (st->aborted)
        printf(" RESULT: FAILED - frame %ld exceeded the retry limit; transmission aborted.\n",
               st->failed_frame);
    else if (intact)
        printf(" RESULT: SUCCESS - message delivered completely and correctly.\n");
    else
        printf(" RESULT: DELIVERED WITH ERRORS - CRC missed %ld corrupted frame(s).\n", st->undetected);
    printf("=============================================================\n");

    if (g_is_text && rx_len > 0) {
        printf(" Received message: \"");
        for (size_t i = 0; i < rx_len; i++) putchar(isprint(rx[i]) ? rx[i] : '?');
        printf("\"\n");
    } else if (rx_len > 0) {
        printf(" Received bits: ");
        size_t lim = rx_len < 32 ? rx_len : 32;
        for (size_t i = 0; i < lim; i++)
            for (int b = 7; b >= 0; b--) putchar(((rx[i] >> b) & 1) ? '1' : '0');
        if (rx_len > lim) printf("...");
        printf("\n");
    }
}

/* ========================================================================== */
/*                            Input utilities                                 */
/* ========================================================================== */
static int read_line(char *buf, size_t size)
{
    g_input_too_long = 0;
    if (!fgets(buf, (int)size, stdin)) return 0;
    size_t n = strlen(buf);
    if (n > 0 && buf[n - 1] == '\n') {
        buf[--n] = '\0';
        if (n > 0 && buf[n - 1] == '\r') buf[--n] = '\0';
    } else {
        int c, extra = 0;
        while ((c = getchar()) != '\n' && c != EOF) extra = 1;
        if (extra) g_input_too_long = 1;
    }
    return 1;
}

static void trim(char *s)
{
    size_t n = strlen(s), a = 0;
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    while (s[a] && isspace((unsigned char)s[a])) a++;
    if (a) memmove(s, s + a, strlen(s + a) + 1);
}

/* returns 1 if a valid value was stored, 0 if user pressed Enter (cancel) */
static int ask_double(const char *prompt, double lo, double hi, double *out)
{
    char line[128];
    for (;;) {
        printf("%s [%g - %g, Enter = keep]: ", prompt, lo, hi);
        if (!read_line(line, sizeof line)) { printf("\n"); exit(0); }
        trim(line);
        if (line[0] == '\0') return 0;
        char *end;
        double v = strtod(line, &end);
        if (*end != '\0' || v < lo || v > hi) { printf("  Invalid value. Try again.\n"); continue; }
        *out = v;
        return 1;
    }
}

static int ask_int(const char *prompt, long lo, long hi, long *out)
{
    char line[128];
    for (;;) {
        printf("%s [%ld - %ld, Enter = keep]: ", prompt, lo, hi);
        if (!read_line(line, sizeof line)) { printf("\n"); exit(0); }
        trim(line);
        if (line[0] == '\0') return 0;
        char *end;
        long v = strtol(line, &end, 10);
        if (*end != '\0' || v < lo || v > hi) { printf("  Invalid value. Try again.\n"); continue; }
        *out = v;
        return 1;
    }
}

/* ========================================================================== */
/*                          Data Input Module                                 */
/* ========================================================================== */
static void set_sample(void)
{
    const char *s = "BitBridge simulates reliable data transmission over a noisy channel using CRC and Stop-and-Wait ARQ.";
    g_len = strlen(s);
    memcpy(g_data, s, g_len);
    g_is_text = 1;
}

static void input_text(void)
{
    static char line[MAX_DATA + 8];
    printf("Enter text message (max %d characters, Enter = cancel):\n> ", MAX_DATA);
    if (!read_line(line, sizeof line)) { printf("\n"); exit(0); }
    if (g_input_too_long || strlen(line) > MAX_DATA) {
        printf("  Input too long. Maximum is %d characters. Data not changed.\n", MAX_DATA);
        return;
    }
    if (line[0] == '\0') { printf("  Cancelled. Data not changed.\n"); return; }
    g_len = strlen(line);
    memcpy(g_data, line, g_len);
    g_is_text = 1;
    printf("  Stored %zu bytes of text.\n", g_len);
}

static void input_binary(void)
{
    static char line[LINE_BUF];
    printf("Enter binary data using only 0 and 1 (spaces allowed, max %d bits, Enter = cancel):\n> ",
           MAX_DATA * 8);
    if (!read_line(line, sizeof line)) { printf("\n"); exit(0); }
    if (g_input_too_long) {
        printf("  Input too long. Maximum is %d bits. Data not changed.\n", MAX_DATA * 8);
        return;
    }

    static char bits[LINE_BUF];
    size_t nb = 0;
    for (size_t i = 0; line[i]; i++) {
        if (line[i] == ' ' || line[i] == '\t') continue;
        if (line[i] != '0' && line[i] != '1') {
            printf("  Invalid character '%c'. Only 0 and 1 are allowed. Data not changed.\n", line[i]);
            return;
        }
        bits[nb++] = line[i];
    }
    if (nb == 0) { printf("  Cancelled. Data not changed.\n"); return; }
    if (nb > (size_t)MAX_DATA * 8) {
        printf("  Too many bits (max %d). Data not changed.\n", MAX_DATA * 8);
        return;
    }

    size_t pad = (8 - nb % 8) % 8;
    for (size_t i = 0; i < pad; i++) bits[nb++] = '0';
    if (pad) printf("  Note: padded with %zu zero bit(s) to complete the last byte.\n", pad);

    g_len = nb / 8;
    for (size_t i = 0; i < g_len; i++) {
        uint8_t v = 0;
        for (int b = 0; b < 8; b++) v = (uint8_t)((v << 1) | (bits[i * 8 + b] - '0'));
        g_data[i] = v;
    }
    g_is_text = 0;
    printf("  Stored %zu bytes (%zu bits).\n", g_len, g_len * 8);
}

static void show_data(void)
{
    if (g_len == 0) { printf(" Current data: (none)\n"); return; }
    printf(" Current data (%zu bytes, %s): ", g_len, g_is_text ? "text" : "binary");
    if (g_is_text) {
        printf("\"");
        size_t lim = g_len < 80 ? g_len : 80;
        for (size_t i = 0; i < lim; i++) putchar(isprint(g_data[i]) ? g_data[i] : '?');
        printf("%s\"\n", g_len > lim ? "..." : "");
    } else {
        size_t lim = g_len < 16 ? g_len : 16;
        for (size_t i = 0; i < lim; i++)
            for (int b = 7; b >= 0; b--) putchar(((g_data[i] >> b) & 1) ? '1' : '0');
        printf("%s\n", g_len > lim ? "..." : "");
    }
}

static void show_settings(const Config *c)
{
    printf("\n------------------- CURRENT SETTINGS -------------------\n");
    show_data();
    printf(" Noise probability (per bit) : %g\n", c->noise);
    printf(" Frame payload size          : %d bytes\n", c->payload);
    printf(" Max retransmissions / frame : %d\n", c->max_retries);
    printf(" ACK/NAK loss probability    : %g\n", c->fb_loss);
    printf(" Burst error length          : %d bit(s)\n", g_burst);
    printf(" Window size / RTT (GBN, SR) : %d frames / %d slots\n", g_window, g_rtt);
    printf(" Verbose frame log           : %s\n", c->verbose ? "ON" : "OFF");
    printf(" Random seed                 : %llu\n", (unsigned long long)c->seed);
    printf("--------------------------------------------------------\n");
}

/* ========================================================================== */
/*                         Menu actions                                       */
/* ========================================================================== */
static void action_run(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    static uint8_t rx[MAX_DATA + MAX_PAYLOAD];
    size_t rx_len = 0;
    Stats st;

    rng_seed(cfg->seed);                       /* same seed -> same result */
    printf("\nStarting Stop-and-Wait ARQ simulation...\n");
    run_simulation(g_data, g_len, cfg, &st, rx, &rx_len, cfg->verbose);
    print_stats(cfg, &st, rx, rx_len, g_len);
}

static void action_compare(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    static const double levels[] = { 0.0, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.02, 0.05, 0.10 };
    static uint8_t rx[MAX_DATA + MAX_PAYLOAD];

    printf("\nComparing noise levels (payload=%d, max retries=%d, ACK loss=%g, seed=%llu)\n",
           cfg->payload, cfg->max_retries, cfg->fb_loss, (unsigned long long)cfg->seed);
    printf("%-8s %6s %6s %8s %8s %8s %9s %11s  %s\n",
           "Noise", "Frames", "Tx", "Retx", "Corrupt", "Undetect", "BitErr", "BER", "Result");
    printf("------------------------------------------------------------------------------------------\n");

    for (size_t k = 0; k < sizeof levels / sizeof levels[0]; k++) {
        Config c = *cfg;
        c.noise = levels[k];
        c.verbose = 0;
        Stats st;
        size_t rx_len = 0;
        rng_seed(c.seed);
        run_simulation(g_data, g_len, &c, &st, rx, &rx_len, 0);
        double ber = st.bits_sent ? (double)st.bit_errors / (double)st.bits_sent : 0.0;
        const char *res = st.aborted ? "FAILED"
                        : (rx_len == g_len && st.residual_errors == 0) ? "OK" : "ERRORS";
        printf("%-8g %6ld %6ld %8ld %8ld %8ld %9lld %11.6f  %s\n",
               c.noise, st.frames_total, st.transmissions, st.retransmissions,
               st.corrupted, st.undetected, st.bit_errors, ber, res);
    }
    printf("------------------------------------------------------------------------------------------\n");
    printf("Observation: higher noise -> more corrupted frames -> more retransmissions;\n"
           "at very high noise the retry limit may be exceeded and transmission fails.\n");
}

static void action_crc_demo(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    uint8_t f[MAX_FRAME], pl[MAX_PAYLOAD];
    size_t plen = g_len < (size_t)cfg->payload ? g_len : (size_t)cfg->payload;
    size_t flen = build_frame(0, g_data, plen, f);

    printf("\n--------------------- FRAME & CRC DEMO ---------------------\n");
    printf(" Frame structure : [ID 1B][LEN 1B][PAYLOAD %zuB][CRC-16 2B]  = %zu bytes\n", plen, flen);
    printf(" CRC polynomial  : x^16 + x^12 + x^5 + 1 (0x1021), init 0xFFFF\n");
    printf(" Frame (hex)     : "); print_hex(f, flen); printf("\n");
    printf(" Computed CRC    : 0x%04X\n", crc16(f, flen - CRC_LEN));

    uint8_t exp = 0; size_t got;
    RxResult r = receiver_process(f, flen, &exp, pl, &got);
    printf(" Receiver (clean frame)      : %s\n", r == RX_NEW ? "CRC OK -> accepted" : "rejected");

    f[HDR_LEN] ^= 0x01;                         /* flip one payload bit */
    exp = 0;
    r = receiver_process(f, flen, &exp, pl, &got);
    printf(" Frame after 1-bit error     : "); print_hex(f, flen); printf("\n");
    printf(" Receiver (corrupted frame)  : %s\n",
           r == RX_BAD_CRC ? "CRC MISMATCH -> error detected, NAK sent" : "not detected!");
    printf("--------------------------------------------------------\n");
}

/* ========================================================================== */
/*                                  main                                      */
/* ========================================================================== */
/* ----- Number -> Bits converter (menu option 14) ----- */
static void action_number(void)
{
    long v;
    if (!ask_int("  Enter a whole number", 0, 2147483647L, &v)) return;
    unsigned long n = (unsigned long)v;
    int w = (n < 256UL) ? 8 : (n < 65536UL) ? 16 : 32;

    printf("\n  Decimal %lu  ->  Binary (%d bits)\n\n", n, w);
    if (w <= 16) {
        printf("  Place value : ");
        for (int i = w - 1; i >= 0; i--) printf("%-5lu", 1UL << i);
        printf("\n  Bit         : ");
        for (int i = w - 1; i >= 0; i--) printf("[%d]  ", (int)((n >> i) & 1UL));
        printf("\n");
    }
    printf("  Binary      : ");
    for (int i = w - 1; i >= 0; i--) {
        putchar(((n >> i) & 1UL) ? '1' : '0');
        if (i % 8 == 0 && i) putchar(' ');
    }
    printf("\n  Hex / Octal : 0x%lX / %lo\n  Sum of bits : ", n, n);
    int first = 1;
    for (int i = w - 1; i >= 0; i--)
        if ((n >> i) & 1UL) { printf("%s%lu", first ? "" : " + ", 1UL << i); first = 0; }
    if (first) printf("0");
    printf(" = %lu\n\n  Division by 2 method:\n", n);
    unsigned long q = n;
    if (q == 0) printf("    0 / 2 = 0  remainder 0\n");
    while (q > 0) { printf("    %lu / 2 = %lu  remainder %lu\n", q, q / 2, q % 2); q /= 2; }

    char ans[16];
    printf("\n  Use these bits as the message to transmit? (y/n): ");
    if (!read_line(ans, sizeof ans)) { printf("\n"); exit(0); }
    if (ans[0] == 'y' || ans[0] == 'Y') {
        g_len = (size_t)(w / 8);
        for (size_t i = 0; i < g_len; i++)
            g_data[i] = (uint8_t)((n >> (8 * (g_len - 1 - i))) & 0xFFUL);
        g_is_text = 0;
        printf("  Loaded %zu byte(s). Choose option 10 to transmit them.\n", g_len);
    }
}

/* ========================================================================== */
/*                     ADVANCED FEATURES (options 15 - 18)                    */
/* ========================================================================== */
typedef struct { long tx, retx, time; int fail; } ProtoRes;

static uint32_t crc32_calc(const uint8_t *b, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= b[i];
        for (int k = 0; k < 8; k++) c = (c & 1u) ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
    }
    return ~c;
}

/* Sends frame number idx once through the channel; 1 if the receiver accepts it */
static int send_ok(const uint8_t *data, size_t len, size_t idx, const Config *cfg)
{
    uint8_t tx[MAX_FRAME], pl[MAX_PAYLOAD];
    size_t pay = (size_t)cfg->payload, off = idx * pay;
    size_t plen = (len - off < pay) ? (len - off) : pay;
    size_t flen = build_frame((uint8_t)(idx & 0xFF), data + off, plen, tx);
    channel_transmit(tx, flen, cfg->noise);
    uint8_t exp = (uint8_t)(idx & 0xFF);
    size_t got;
    return receiver_process(tx, flen, &exp, pl, &got) == RX_NEW;
}

/* Time model: one frame = 1 slot; every round trip costs g_rtt extra slots. */
static ProtoRes proto_sw(const uint8_t *d, size_t len, const Config *c)
{
    ProtoRes r = {0, 0, 0, 0};
    size_t n = (len + c->payload - 1) / c->payload, done = 0;
    for (size_t i = 0; i < n && !r.fail; i++) {
        int att = 0;
        for (;;) {
            r.tx++; r.time += 1 + g_rtt;
            if (send_ok(d, len, i, c)) { done++; break; }
            if (++att > c->max_retries) { r.fail = 1; break; }
        }
    }
    r.retx = r.tx - (long)done;
    return r;
}

static ProtoRes proto_gbn(const uint8_t *d, size_t len, const Config *c)
{
    static int fails[MAX_DATA + 1];
    ProtoRes r = {0, 0, 0, 0};
    size_t n = (len + c->payload - 1) / c->payload, base = 0, W = (size_t)g_window;
    memset(fails, 0, sizeof fails);
    while (base < n) {
        size_t k = (n - base < W) ? (n - base) : W, bad = k;
        for (size_t j = 0; j < k; j++)
            if (bad == k && !send_ok(d, len, base + j, c)) bad = j;   /* rest are discarded */
        r.tx += (long)k; r.time += (long)k + g_rtt;
        base += bad;
        if (bad < k && ++fails[base] > c->max_retries) { r.fail = 1; break; }
    }
    r.retx = r.tx - (long)base;
    return r;
}

static ProtoRes proto_sr(const uint8_t *d, size_t len, const Config *c)
{
    static int fails[MAX_DATA + 1];
    static unsigned char acked[MAX_DATA + 1];
    ProtoRes r = {0, 0, 0, 0};
    size_t n = (len + c->payload - 1) / c->payload, base = 0, W = (size_t)g_window, cnt = 0;
    memset(fails, 0, sizeof fails); memset(acked, 0, sizeof acked);
    while (base < n && !r.fail) {
        size_t hi = (base + W < n) ? base + W : n;
        long sent = 0;
        for (size_t i = base; i < hi; i++) {
            if (acked[i]) continue;
            sent++;
            if (send_ok(d, len, i, c)) { acked[i] = 1; cnt++; }
            else if (++fails[i] > c->max_retries) r.fail = 1;
        }
        r.tx += sent; r.time += sent + g_rtt;
        while (base < n && acked[base]) base++;
    }
    r.retx = r.tx - (long)cnt;
    return r;
}

static void action_protocols(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    static const double lv[] = { 0.0, 0.0005, 0.001, 0.002, 0.005, 0.01 };
    const int RUNS = 20;
    printf("\nPROTOCOL RACE  (window=%d, RTT=%d slots, payload=%d, retries=%d, burst=%d, %d runs/level)\n",
           g_window, g_rtt, cfg->payload, cfg->max_retries, g_burst, RUNS);
    printf("Average completion time in slots (lower = faster).  * = some runs failed, FAIL = all failed\n\n");
    printf("%-8s | %-15s | %-15s | %-15s | %s\n", "Noise", "Stop-and-Wait", "Go-Back-N", "Sel. Repeat", "Winner");
    printf("---------+-----------------+-----------------+-----------------+-----------\n");
    for (size_t li = 0; li < sizeof lv / sizeof lv[0]; li++) {
        double avg[3]; int fl[3]; char cell[3][24];
        for (int pr = 0; pr < 3; pr++) {
            double sum = 0; int ok = 0; fl[pr] = 0;
            for (int t = 0; t < RUNS; t++) {
                Config c = *cfg; c.noise = lv[li];
                rng_seed(cfg->seed + (uint64_t)t * 7919u + li);
                ProtoRes r = pr == 0 ? proto_sw(g_data, g_len, &c)
                           : pr == 1 ? proto_gbn(g_data, g_len, &c) : proto_sr(g_data, g_len, &c);
                if (r.fail) fl[pr]++; else { sum += (double)r.time; ok++; }
            }
            avg[pr] = ok ? sum / ok : -1.0;
            if (!ok) snprintf(cell[pr], sizeof cell[pr], "FAIL");
            else snprintf(cell[pr], sizeof cell[pr], "%.1f%s", avg[pr], fl[pr] ? "*" : "");
        }
        int best = -1;
        for (int pr = 0; pr < 3; pr++)
            if (avg[pr] >= 0 && (best < 0 || avg[pr] < avg[best] - 1e-9)) best = pr;
        static const char *nm[] = { "Stop-and-Wait", "Go-Back-N", "Sel. Repeat" };
        printf("%-8g | %-15s | %-15s | %-15s | %s\n", lv[li], cell[0], cell[1], cell[2],
               best < 0 ? "-" : (avg[1] >= 0 && avg[2] >= 0 && avg[1] - avg[2] < 1e-9 && avg[2] - avg[1] < 1e-9 && best != 0)
                                ? "Tie (GBN = SR)" : nm[best]);
    }
    printf("\nSelective Repeat resends only damaged frames, Go-Back-N resends the whole tail,\n"
           "Stop-and-Wait wastes time waiting for every ACK (worst when RTT is large).\n");
}

static void action_detection(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    if (cfg->noise <= 0.0) { printf("  Set a noise probability above 0 first (option 4).\n"); return; }
    size_t plen = g_len < (size_t)cfg->payload ? g_len : (size_t)cfg->payload;
    uint8_t orig[MAX_PAYLOAD], t[MAX_PAYLOAD];
    memcpy(orig, g_data, plen);
    int op = 0; for (size_t i = 0; i < plen; i++) op ^= popcount8(orig[i]) & 1;
    unsigned sum0 = 0; for (size_t i = 0; i < plen; i++) sum0 += orig[i];
    uint16_t c16 = crc16(orig, plen);
    uint32_t c32 = crc32_calc(orig, plen);

    const long TARGET = 20000, MAXTRY = 1000000;
    long trials = 0, tries = 0, miss[4] = {0, 0, 0, 0};
    rng_seed(cfg->seed);
    while (trials < TARGET && tries < MAXTRY) {
        tries++;
        memcpy(t, orig, plen);
        if (channel_transmit(t, plen, cfg->noise) == 0) continue;
        trials++;
        int p = 0; for (size_t i = 0; i < plen; i++) p ^= popcount8(t[i]) & 1;
        unsigned s = 0; for (size_t i = 0; i < plen; i++) s += t[i];
        if (p == op) miss[0]++;
        if ((s & 0xFF) == (sum0 & 0xFF)) miss[1]++;
        if (crc16(t, plen) == c16) miss[2]++;
        if (crc32_calc(t, plen) == c32) miss[3]++;
    }
    if (trials == 0) { printf("  Noise too low: no corrupted frames were produced. Increase noise.\n"); return; }
    static const char *nm[] = { "Even parity (1 bit)", "Checksum (8 bit)", "CRC-16 (16 bit)", "CRC-32 (32 bit)" };
    printf("\nERROR DETECTION COMPARISON  (%zu-byte payload, noise=%g, burst=%d, %ld corrupted frames)\n",
           plen, cfg->noise, g_burst, trials);
    printf("---------------------------------------------------------------------\n");
    printf("%-22s %12s %12s %14s\n", "Method", "Detected", "Missed", "Detection rate");
    printf("---------------------------------------------------------------------\n");
    for (int i = 0; i < 4; i++)
        printf("%-22s %12ld %12ld %13.4f%%\n", nm[i], trials - miss[i], miss[i],
               100.0 * (double)(trials - miss[i]) / (double)trials);
    printf("---------------------------------------------------------------------\n");
    printf("Parity misses every even number of flips; checksum misses compensating errors;\n"
           "CRC detects all burst errors up to its width, which is why networks use it.\n");
}

/* ---------------- Hamming(7,4) error CORRECTION (option 19) ---------------- */
static void ham_encode(int d, int cw[8])
{
    int d1 = (d >> 3) & 1, d2 = (d >> 2) & 1, d3 = (d >> 1) & 1, d4 = d & 1;
    cw[3] = d1; cw[5] = d2; cw[6] = d3; cw[7] = d4;
    cw[1] = d1 ^ d2 ^ d4;  cw[2] = d1 ^ d3 ^ d4;  cw[4] = d2 ^ d3 ^ d4;
}

static int ham_decode(int cw[8], int *syn)
{
    int s = (cw[1] ^ cw[3] ^ cw[5] ^ cw[7]) | ((cw[2] ^ cw[3] ^ cw[6] ^ cw[7]) << 1)
          | ((cw[4] ^ cw[5] ^ cw[6] ^ cw[7]) << 2);
    if (s) cw[s] ^= 1;                       /* syndrome = position of the bad bit */
    if (syn) *syn = s;
    return (cw[3] << 3) | (cw[5] << 2) | (cw[6] << 1) | cw[7];
}

static void action_hamming(const Config *cfg)
{
    if (g_len == 0) { printf("  No data entered. Use option 1, 2 or 3 first.\n"); return; }
    if (cfg->noise <= 0.0) { printf("  Set a noise probability above 0 first (option 4).\n"); return; }

    int d = (g_data[0] >> 4) & 0xF, cw[8], syn;
    ham_encode(d, cw);
    printf("\nHAMMING(7,4) ERROR CORRECTION\n");
    printf("---------------------------------------------------------------\n");
    printf(" Data nibble        : %d%d%d%d\n", (d>>3)&1, (d>>2)&1, (d>>1)&1, d&1);
    printf(" Codeword (p1 p2 d1 p3 d2 d3 d4): ");
    for (int i = 1; i <= 7; i++) printf("%d", cw[i]);
    cw[5] ^= 1;
    printf("\n After noise flips bit 5        : ");
    for (int i = 1; i <= 7; i++) printf("%d", cw[i]);
    int out = ham_decode(cw, &syn);
    printf("\n Syndrome = %d  -> receiver flips bit %d back\n", syn, syn);
    printf(" Corrected data     : %d%d%d%d  (%s)\n", (out>>3)&1, (out>>2)&1, (out>>1)&1, out&1,
           out == d ? "CORRECT, no retransmission needed" : "wrong");

    const int REPS = 300;
    size_t nib = ((g_len < 64) ? g_len : 64) * 2;
    long long raw_err = 0, ham_err = 0, corrected = 0, total = 0;
    rng_seed(cfg->seed);
    for (int r = 0; r < REPS; r++)
        for (size_t k = 0; k < nib; k++) {
            int v = (k & 1) ? (g_data[k / 2] & 0xF) : ((g_data[k / 2] >> 4) & 0xF), x = v;
            for (int b = 0; b < 4; b++) if (rng_uniform() < cfg->noise) x ^= (1 << b);
            raw_err += popcount8((uint8_t)(x ^ v));
            ham_encode(v, cw);
            for (int i = 1; i <= 7; i++) if (rng_uniform() < cfg->noise) cw[i] ^= 1;
            int y = ham_decode(cw, &syn);
            if (syn && y == v) corrected++;
            ham_err += popcount8((uint8_t)(y ^ v));
            total += 4;
        }
    printf("---------------------------------------------------------------\n");
    printf(" Simulation: %d rounds x %zu nibbles, noise = %g\n", REPS, nib, cfg->noise);
    printf(" Without coding  : %lld wrong bits of %lld  (BER %.6f)\n", raw_err, total, (double)raw_err / total);
    printf(" With Hamming    : %lld wrong bits of %lld  (BER %.6f)\n", ham_err, total, (double)ham_err / total);
    printf(" Single-bit errors fixed automatically: %lld\n", corrected);
    printf(" Cost: 7 bits sent for every 4 data bits (75%% overhead).\n");
    printf(" Note: Hamming fixes 1 error per codeword; 2+ errors in one codeword get miscorrected,\n"
           "       so CRC + ARQ is still needed for noisy channels.\n");
    printf("---------------------------------------------------------------\n");
}

static void print_menu(void)
{
    printf("\n=============== BitBridge : Smart Data Transmission ===============\n");
    printf("            and Reliability Simulator   (CSE 312)\n");
    printf("===================================================================\n");
    printf("  1. Enter text message\n");
    printf("  2. Enter binary data (0/1)\n");
    printf("  3. Load sample message\n");
    printf("  4. Set noise probability (per-bit error probability)\n");
    printf("  5. Set frame payload size\n");
    printf("  6. Set maximum retransmissions (retry limit)\n");
    printf("  7. Set ACK/NAK loss probability\n");
    printf("  8. Toggle verbose frame log\n");
    printf("  9. Set random seed\n");
    printf(" 10. RUN SIMULATION\n");
    printf(" 11. Compare different noise levels\n");
    printf(" 12. Frame & CRC demo\n");
    printf(" 13. Show current settings\n");
    printf(" 14. Convert a number to bits\n");
    printf(" 15. Set burst error length (realistic interference)\n");
    printf(" 16. Set window size and RTT (Go-Back-N / Sel. Repeat)\n");
    printf(" 17. PROTOCOL RACE: Stop-and-Wait vs Go-Back-N vs Selective Repeat\n");
    printf(" 18. Error detection comparison: Parity / Checksum / CRC-16 / CRC-32\n");
    printf(" 19. Hamming(7,4) error CORRECTION demo\n");
    printf("  0. Exit\n");
    printf("-------------------------------------------------------------------\n");
    printf("Choose an option: ");
}

int main(void)
{
    Config cfg;
    cfg.noise       = 0.01;
    cfg.fb_loss     = 0.0;
    cfg.payload     = 16;
    cfg.max_retries = 10;
    cfg.verbose     = 1;
    cfg.seed        = make_time_seed();

    set_sample();

    char line[128];
    for (;;) {
        print_menu();
        if (!read_line(line, sizeof line)) { printf("\n"); break; }
        trim(line);
        char *end;
        long ch = strtol(line, &end, 10);
        if (line[0] == '\0' || *end != '\0') { printf("  Please enter a number from the menu.\n"); continue; }

        switch (ch) {
            case 1:  input_text();   break;
            case 2:  input_binary(); break;
            case 3:  set_sample(); printf("  Sample message loaded.\n"); show_data(); break;
            case 4: {
                double v;
                if (ask_double("  Noise probability", 0.0, 1.0, &v)) cfg.noise = v;
                printf("  Noise probability = %g\n", cfg.noise);
                break;
            }
            case 5: {
                long v;
                if (ask_int("  Payload bytes per frame", 1, MAX_PAYLOAD, &v)) cfg.payload = (int)v;
                printf("  Payload size = %d bytes\n", cfg.payload);
                break;
            }
            case 6: {
                long v;
                if (ask_int("  Max retransmissions per frame", 0, 100, &v)) cfg.max_retries = (int)v;
                printf("  Max retries = %d\n", cfg.max_retries);
                break;
            }
            case 7: {
                double v;
                if (ask_double("  ACK/NAK loss probability", 0.0, 0.95, &v)) cfg.fb_loss = v;
                printf("  ACK/NAK loss probability = %g\n", cfg.fb_loss);
                break;
            }
            case 8:
                cfg.verbose = !cfg.verbose;
                printf("  Verbose frame log is now %s.\n", cfg.verbose ? "ON" : "OFF");
                break;
            case 9: {
                long v;
                if (ask_int("  Seed (0 = random)", 0, 2147483647L, &v))
                    cfg.seed = v ? (uint64_t)v : make_time_seed();
                printf("  Seed = %llu\n", (unsigned long long)cfg.seed);
                break;
            }
            case 10: action_run(&cfg);      break;
            case 11: action_compare(&cfg);  break;
            case 12: action_crc_demo(&cfg); break;
            case 13: show_settings(&cfg);   break;
            case 14: action_number();       break;
            case 15: {
                long v;
                if (ask_int("  Burst length in bits (1 = single-bit errors)", 1, 32, &v)) g_burst = (int)v;
                printf("  Burst length = %d\n", g_burst);
                break;
            }
            case 16: {
                long v;
                if (ask_int("  Window size (frames)", 1, 16, &v)) g_window = (int)v;
                if (ask_int("  Round-trip delay (slots)", 0, 50, &v)) g_rtt = (int)v;
                printf("  Window = %d, RTT = %d slots\n", g_window, g_rtt);
                break;
            }
            case 17: action_protocols(&cfg); break;
            case 18: action_detection(&cfg); break;
            case 19: action_hamming(&cfg);   break;
            case 0:
                printf("Thank you for using BitBridge. Goodbye!\n");
                return 0;
            default:
                printf("  Invalid option. Choose 0-19.\n");
        }
    }
    return 0;
}
