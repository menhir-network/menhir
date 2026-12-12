/*
 * Copyright (c) 2026-present The Menhir developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * Test-only (MNH-81 r2). free() and realloc() write a backtrace to SECRET_TRACE_FILE when the heap block they release
 * still holds one of the comma-separated markers in SECRET_TRACE_MARKERS. A copy of a secret that is released without
 * being wiped is traced, with the code that released it. Loaded with DYLD_INSERT_LIBRARIES on macOS by
 * wallet_mnh_secret_copies.py; it does not change what the process returns.
 */
#include <execinfo.h>
#include <fcntl.h>
#include <malloc/malloc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DYLD_INTERPOSE(_r, _e) __attribute__((used)) static struct { const void* r; const void* e; } _interpose_##_e \
    __attribute__((section("__DATA,__interpose"))) = {(const void*)(unsigned long)&_r, (const void*)(unsigned long)&_e};

#define MAX_MARKERS 8
#define MAX_MARKER_LEN 128

static char g_markers[MAX_MARKERS][MAX_MARKER_LEN];
static size_t g_marker_len[MAX_MARKERS];
static int g_markers_n = 0;
static int g_fd = -1;
static int g_ready = 0;
static __thread int t_in_check;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static void init_once(void)
{
    if (g_ready) return;
    g_ready = 1;
    const char* file = getenv("SECRET_TRACE_FILE");
    if (file) g_fd = open(file, O_WRONLY | O_CREAT | O_APPEND, 0644);
    const char* list = getenv("SECRET_TRACE_MARKERS");
    while (list && *list && g_markers_n < MAX_MARKERS) {
        const char* comma = strchr(list, ',');
        size_t len = comma ? (size_t)(comma - list) : strlen(list);
        if (len > MAX_MARKER_LEN - 1) len = MAX_MARKER_LEN - 1;
        memcpy(g_markers[g_markers_n], list, len);
        g_marker_len[g_markers_n++] = len;
        list = comma ? comma + 1 : NULL;
    }
}

static void check_block(void* p, const char* what)
{
    if (!p || t_in_check) return;
    t_in_check = 1;
    pthread_mutex_lock(&g_mu);
    init_once();
    if (g_fd >= 0 && g_markers_n > 0) {
        size_t size = malloc_size(p);
        for (int i = 0; i < g_markers_n; ++i) {
            if (size >= g_marker_len[i] && memmem(p, size, g_markers[i], g_marker_len[i])) {
                char header[96];
                int n = snprintf(header, sizeof header, "=== %s of a %zu-byte block holding marker %d\n", what, size, i);
                if (n > 0) write(g_fd, header, (size_t)n);
                void* frames[40];
                int count = backtrace(frames, 40);
                backtrace_symbols_fd(frames, count, g_fd);
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_mu);
    t_in_check = 0;
}

static void traced_free(void* p)
{
    check_block(p, "free");
    free(p);
}

static void* traced_realloc(void* p, size_t n)
{
    check_block(p, "realloc");
    return realloc(p, n);
}

DYLD_INTERPOSE(traced_free, free)
DYLD_INTERPOSE(traced_realloc, realloc)
