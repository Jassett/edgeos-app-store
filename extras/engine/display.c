// SPDX-License-Identifier: GPL-2.0-or-later
// UniFi App Store, 2026-12-30. Terminal adapter for ludocode/doom-cli.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
static void *copy_end(void *out, const void *in, size_t n) {
    return (char *)memcpy(out, in, n) + n;
}
#define mempcpy copy_end
#endif

static void emit_cell(int, int, int, int, int, int, int, int, int);
// The engine uses an enum for boolean. Import the player ABI before
// doom-cli includes stdbool.h, which otherwise changes player field offsets.
#include "doomtype.h"
#include "upstream_cli.inc"
#include "doomstat.h"
_Static_assert(sizeof(boolean) == sizeof(int), "Unexpected player ABI");
#include "d_items.h"

enum { MAX_W = 160, MAX_H = 60, FRAME_MS = 50, IDLE_MS = 120000 };
static int tty_fd = -1;
static struct termios original;
static volatile sig_atomic_t stopping;
static unsigned last_input, start_ms;
static int width, height, left_edge, top_edge;
// UniFi Debug can report 0x0 to the kernel even with 20 visible rows.
static int fallback_w = 80, fallback_h = 20;
static int expecting_size, remote_console;
static uint32_t previous[MAX_W * MAX_H];
static int next_x, current_y, fg_code, bg_code;
static unsigned char gamma_lut[256];
static uint32_t scaled[MAX_W * MAX_H * 4];

static void on_stop(int sig) { stopping = sig; }
static void restore(void) {
    if (tty_fd < 0) return;
    static const char reset[] = "\033[0m\033[?25h\033[?1049l";
    tcsetattr(0, TCSAFLUSH, &original);
    (void)write(tty_fd, reset, sizeof(reset)-1);
    close(tty_fd);
    tty_fd = -1;
}

uint32_t DG_GetTicksMs(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(71);
    return (uint32_t)((uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000) - start_ms;
}

void DG_SetWindowTitle(const char *title) { (void)title; }

static void send_frame(void) {
    size_t off = 0;
    while (!stopping && off < buffer_count) {
        // Some console relays decode each packet independently. Keep each
        // burst small and never deliberately split a multibyte block glyph.
        size_t end = buffer_count;
        if (remote_console && end - off > 768) {
            end = off + 768;
            while (((unsigned char)buffer[end] & 0xc0) == 0x80) --end;
        }
        ssize_t sent = write(tty_fd, buffer + off, end - off);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) exit(0);
        off += (size_t)sent;
        if (remote_console && off < buffer_count) usleep(400);
    }
    buffer_count = 0;
    if (stopping) exit(0);
}

void DG_Init(void) {
    buffer_capacity = 32768;
    buffer = malloc(buffer_capacity);
    if (!buffer) exit(71);
    dest_buffer = scaled;
    cli_mode = cli_mode_quadrant;
    cli_colors = cli_colors_8bit;
    noise_enabled = false;
    key_repeat_delay = 125;
    key_repeat_rate = 75;
    for (int i = 0; i < 256; ++i)
        gamma_lut[i] = i + i * (255-i) / 320;
}

static void press_byte(unsigned char b) {
    int k = 0;
    switch (toupper(b)) {
        case 'Q': case 3: case 4: exit(0);
        case 'W': k = KEY_UPARROW; break;
        case 'S': k = KEY_DOWNARROW; break;
        case 'A': k = KEY_STRAFE_L; break;
        case 'D': k = KEY_STRAFE_R; break;
        case 'Z': case ' ': k = KEY_FIRE; break;
        case 'E': k = KEY_USE; break;
        case 'P': k = KEY_PAUSE; break;
        case '\t': k = KEY_TAB; break;
        case '\r': case '\n': k = KEY_ENTER; break;
        case 127: case 8: k = KEY_BACKSPACE; break;
        case 27: k = KEY_ESCAPE; break;
        case 'Y': case 'N': case '1': case '2': case '3':
        case '4': case '5': case '6': case '7': case '-': case '=': k = tolower(b); break;
        default: break;
    }
    if (k) keypress(k, true);
}

void doomcli_read_input(void) {
    // Escape sequences may arrive in separate SSH packets. Read in bounded batches.
    static unsigned checked, first_esc;
    static int esc;
    static int row, col, second;
    unsigned now = DG_GetTicksMs();
    if (stopping || now - last_input >= IDLE_MS) exit(0);
    if (now > 2000) expecting_size = 0;
    if (now == checked) return;
    checked = now;
    unsigned char keys[32];
    ssize_t n = read(0, keys, sizeof keys);
    if (n < 0 && errno != EINTR && errno != EAGAIN) exit(0);
    if (n > 0) last_input = now;
    for (int i = 0; i < n; i++) {
        unsigned char b = keys[i];
        if (esc == 1 && (b == '[' || b == 'O')) {
            esc = 2;
            row = col = second = 0;
            continue;
        }
        if (esc == 2) {
            if (b >= '0' && b <= '9') {
                int *part = second ? &col : &row;
                if (*part < 1000) *part = 10 * *part + b - '0';
                continue;
            }
            if (b == ';') { second++; continue; }
            if (b >= 0x30 && b <= 0x3f) continue;
            esc = 0;
            if (b == 'R' && expecting_size && second == 1 && row > 0 && col > 0
                    && row <= 999 && col <= 999) {
                fallback_h = row;
                fallback_w = col;
                expecting_size = 0;
                continue;
            }
            switch (b) {
                case 'A': keypress(KEY_UPARROW,true); break;
                case 'B': keypress(KEY_DOWNARROW,true); break;
                case 'C': keypress(KEY_RIGHTARROW,true); break;
                case 'D': keypress(KEY_LEFTARROW,true); break;
            }
            continue;
        }
        if (esc == 1) press_byte(27);
        esc = 0;
        if (b == 27) { first_esc = now; esc = 1; }
        else press_byte(b);
    }
    if (esc && now - first_esc >= (expecting_size ? 180u : 60u)) {
        if (esc == 1) press_byte(27);
        esc = 0;
    }
}

static void color_code(int code, int is_fg) {
    if (is_fg) buffer_append_literal("\033[38;5;");
    else buffer_append_literal("\033[48;5;");
    buffer_append_byte_decimal(code);
    buffer_append_literal("m");
}

static void emit_cell(int x, int y, int glyph, int fr, int fg, int fb, int br, int bg, int bb) {
    int f = glyph ? color_8bit(fr, fg, fb) : 0, b = color_8bit(br, bg, bb);
    if (f == b) { glyph = 0; f = 0; }
    uint32_t cell = (glyph << 16) | (f << 8) | b;
    uint32_t *last = &previous[y * MAX_W + x];
    if (*last == cell) return;
    *last = cell;
    if (y != current_y || x != next_x)
        buffer_append_format("\033[%d;%dH", top_edge + y, left_edge + x);
    current_y = y;
    next_x = x+1;
    if (glyph && fg_code != f) { color_code(f, 1); fg_code = f; }
    if (bg_code != b) { color_code(b, 0); bg_code = b; }
    buffer_append_cstr(quadrants[glyph]);
}

static void text_line(int row, const char *s, int color) {
    int n = (int)strlen(s);
    if (n > width) n = width;
    buffer_append_format("\033[%d;%dH\033[0;38;5;%d;48;5;234m", row, left_edge, color);
    buffer_append_pad(0, (width-n)/2);
    buffer_append(s, (size_t)n);
    buffer_append_pad(0, width - n - (width-n)/2);
    buffer_append_literal("\033[0m");
}

static void scale_image(void) {
    // Downsample the native frame with a box filter before grouping four pixels per glyph.
    uint32_t *dst = dest_buffer;
    for (int y = 0; y < dest_height; y++) {
        int y0 = y*SCREENHEIGHT/dest_height, y1 = (y+1)*SCREENHEIGHT/dest_height;
        for (int x = 0; x < dest_width; x++) {
            int x0 = x*SCREENWIDTH/dest_width, x1 = (x+1)*SCREENWIDTH/dest_width;
            int r = 0, g = 0, b = 0, count = (x1-x0)*(y1-y0);
            for (int i = y0; i < y1; i++)
                for (int j = x0; j < x1; j++) {
                    struct color c = colors[I_VideoBuffer[i*SCREENWIDTH+j]];
                    r += c.r; g += c.g; b += c.b;
                }
            *dst++ = ((unsigned)gamma_lut[r/count] << 16)
                   | ((unsigned)gamma_lut[g/count] << 8) | gamma_lut[b/count];
        }
    }
}

void DG_DrawFrame(void) {
    static uint32_t next, window;
    static int cols, lines, count, fps;
    static char last_status[128];
    unsigned now = DG_GetTicksMs();
    if (next > now) DG_SleepMs(next-now);
    now = DG_GetTicksMs();
    if (now > next + FRAME_MS) next = now;
    next += FRAME_MS;
    doomcli_read_input();
    struct winsize sz = {0};
    if (ioctl(0, TIOCGWINSZ, &sz) < 0) exit(0);
    remote_console = !sz.ws_col || !sz.ws_row;
    int w = sz.ws_col ? sz.ws_col : fallback_w, h = sz.ws_row ? sz.ws_row : fallback_h;
    if (cols != w || lines != h) {
        cols = w; lines = h;
        buffer_append_literal("\033[0m\033[2J\033[H");
        width = 0;
        if (w < 36 || h < 14) {
            const char *msg = "Resize to 36x14 | Q to exit";
            buffer_append(msg, (size_t)(w-1) < strlen(msg) ? (size_t)(w-1) : strlen(msg));
            send_frame();
            return;
        }
        width = clamp(w-1, 1, MAX_W);
        height = clamp(h-2, 1, MAX_H);
        if (width > height*3) width = height*3;
        if (height > width/3) height = width/3;
        dest_width = 2*width;
        dest_height = 2*height;
        left_edge = 1 + (w-width)/2;
        top_edge = 1 + (h-height)/2;
        const char *help = width >= 77 ? "WASD Move   Arrows Turn   Space Fire   E Use   Tab Map   Esc Menu   Q Exit" :
                           width >= 53 ? "WASD  Arrows  Space Fire  E Use  Tab Map  Esc  Q Exit" :
                           "Arrows  Space Fire  E Use  Q Exit";
        text_line(top_edge + height, help, 252);
        memset(previous, 255, sizeof previous);
        last_status[0] = 0;
    }
    if (!width) return;
    if (now - window >= 1000) {
        fps = (1000*count + (now-window)/2)/(now-window);
        count = 0; window = now;
    }
    ++count;
    char status[128];
    player_t *p = &players[consoleplayer];
    int ammo = -1;
    if ((unsigned)p->readyweapon < NUMWEAPONS) {
        int type = weaponinfo[p->readyweapon].ammo;
        if ((unsigned)type < NUMAMMO) ammo = p->ammo[type];
    }
    char ammo_text[12];
    if (ammo < 0) strcpy(ammo_text, "---");
    else snprintf(ammo_text, sizeof ammo_text, "%3d", ammo);
    if (width >= 49)
        snprintf(status, sizeof status, "FREEDOOM   E%dM%d   HP %3d   AMMO %s   %2d FPS",
                 gameepisode, gamemap, p->health, ammo_text, fps);
    else snprintf(status, sizeof status, "FREEDOOM  HP %d  AMMO %s", p->health, ammo_text);
    if (strcmp(status, last_status)) {
        text_line(top_edge-1, status, 117);
        strcpy(last_status, status);
    }
    scale_image();
    current_y = fg_code = bg_code = -1;
    // Refresh one row at a time to repair stale cells left by the relay.
    static unsigned scrub;
    int repair = -1;
    if (remote_console && now >= scrub) {
        repair = (now/100) % height;
        memset(previous + repair * MAX_W, 255, width * sizeof(*previous));
        scrub = (now/100 + 1) * 100;
    }
    draw_quadrant();
    if (repair >= 0)
        buffer_append_format("\033[0m\033[%d;%dH\033[K", top_edge + repair, left_edge + width);
    if (buffer_count) buffer_append_literal("\033[0m");
    send_frame();
}

int main(int argc, char **argv) {
    if (!isatty(0) || !isatty(1) || tcgetattr(0, &original)) return 64;
    start_ms = DG_GetTicksMs();
    tty_fd = dup(1);
    if (tty_fd < 0 || !freopen("/dev/null", "w", stdout)) return 70;
    atexit(restore);
    signal(SIGHUP, on_stop);
    signal(SIGTERM, on_stop);
    signal(SIGINT, on_stop);
    signal(SIGPIPE, on_stop);
    struct termios t = original;
    t.c_lflag &= ~(ECHO | ICANON | ISIG | IEXTEN);
    t.c_iflag &= ~(IXON | IXOFF);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSAFLUSH, &t)) return 71;
    static const char begin[] = "\033[?1049h\033[?25l\033[r\033[2J\033[H";
    if (write(tty_fd, begin, sizeof(begin)-1) < 0) return 71;
    struct winsize sz = {0};
    if (ioctl(0, TIOCGWINSZ, &sz) == 0 && (!sz.ws_col || !sz.ws_row)) {
        // Ask the terminal for its bottom-right cell once. The normal input
        // loop reads the reply, and any later real PTY size takes precedence.
        static const char probe[] = "\033[999;999H\033[6n\033[H";
        expecting_size = 1;
        if (write(tty_fd, probe, sizeof(probe)-1) < 0) return 71;
    }
    doomgeneric_Create(argc, argv);
    for (;;) doomgeneric_Tick();
}
