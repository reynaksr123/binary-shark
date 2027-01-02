#include "analysis/cfg/cfg_internal.h"
#include "analysis/cfg/cfg_decode.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* ---------- growable vectors ---------- */

int cfg_push_u32(u32 **arr, u32 *n, u32 *cap, u32 v)
{
    if (*n == *cap) {
        u32 c = *cap ? *cap * 2u : 8u;
        u32 *g = (u32 *)realloc(*arr, (size_t)c * sizeof(u32));
        if (!g) return -1;
        *arr = g;
        *cap = c;
    }
    (*arr)[(*n)++] = v;
    return 0;
}

int cfg_push_u64(u64 **arr, u32 *n, u32 *cap, u64 v)
{
    if (*n == *cap) {
        u32 c = *cap ? *cap * 2u : 8u;
        u64 *g = (u64 *)realloc(*arr, (size_t)c * sizeof(u64));
        if (!g) return -1;
        *arr = g;
        *cap = c;
    }
    (*arr)[(*n)++] = v;
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    u64 x = *(const u64 *)a, y = *(const u64 *)b;
    return (x > y) - (x < y);
}

void cfg_dedup_u64(u64 *v, u32 *n)
{
    u32 i, j = 0;

    if (!v || *n < 2) return;
    qsort(v, *n, sizeof(u64), cmp_u64);
    for (i = 1; i < *n; i++)
        if (v[i] != v[j]) v[++j] = v[i];
    *n = j + 1;
}

/* ---------- image helpers ---------- */

int cfg_is_code_section(const image_section_t *sec)
{
    if (!sec || !sec->data || sec->size == 0) return 0;
    return (sec->flags & (IMAGE_SEC_CODE | IMAGE_SEC_EXEC)) != 0;
}

int cfg_section_of(const image_t *img, u64 addr, const image_section_t **out)
{
    u32 i;

    if (out) *out = NULL;
    if (!img) return 0;
    for (i = 0; i < img->section_count; i++) {
        const image_section_t *s = &img->sections[i];
        if (addr >= s->va && addr - s->va < s->size) {
            if (out) *out = s;
            return 1;
        }
    }
    return 0;
}

/* ---------- lookups ---------- */

u32 cfg_block_index_exact(const cfg_function_t *f, u64 addr)
{
    u32 lo = 0, hi;

    if (!f || !f->blocks) return CFG_INVALID_BLOCK;
    hi = f->block_count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2u;
        if (f->blocks[mid].start < addr) lo = mid + 1u;
        else if (f->blocks[mid].start > addr) hi = mid;
        else return mid;
    }
    return CFG_INVALID_BLOCK;
}

u32 cfg_function_index_for_addr(const cfg_engine_t *e, u64 addr)
{
    u32 lo = 0, hi;

    /* Address 0 is a valid function start in relocatable objects; the table
     * lookup below decides whether anything starts there. */
    if (!e || !e->funcs) return CFG_INVALID_FUNC;
    hi = e->func_count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2u;
        if (e->funcs[mid].entry < addr) lo = mid + 1u;
        else hi = mid;
    }
    if (lo < e->func_count && e->funcs[lo].entry == addr) return lo;
    if (lo == 0) return CFG_INVALID_FUNC;
    {
        u32 i = lo - 1u;
        const cfg_function_t *f = &e->funcs[i];
        if (f->end > f->entry && addr >= f->entry && addr < f->end) return i;
    }
    return CFG_INVALID_FUNC;
}

const cfg_function_t *cfg_function_by_entry(const cfg_engine_t *e, u64 entry)
{
    u32 lo = 0, hi;

    if (!e || !e->funcs) return NULL;
    hi = e->func_count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2u;
        if (e->funcs[mid].entry < entry) lo = mid + 1u;
        else hi = mid;
    }
    if (lo < e->func_count && e->funcs[lo].entry == entry) return &e->funcs[lo];
    return NULL;
}

const cfg_function_t *cfg_function_at(const cfg_engine_t *e, u64 addr)
{
    u32 i;

    if (!e || !e->funcs) return NULL;
    i = cfg_function_index_for_addr(e, addr);
    return (i == CFG_INVALID_FUNC) ? NULL : &e->funcs[i];
}

const cfg_block_t *cfg_block_at(const cfg_function_t *f, u64 addr)
{
    u32 lo = 0, hi;

    if (!f || !f->blocks) return NULL;
    hi = f->block_count;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2u;
        if (f->blocks[mid].start <= addr) lo = mid + 1u;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    if (addr < f->blocks[lo - 1u].end) return &f->blocks[lo - 1u];
    return NULL;
}

static int name_ieq(const char *a, const char *b)
{
    for (;; a++, b++) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return 0;
        if (!ca) return 1;
    }
}

static int name_isub(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (!nl) return 0;
    for (; *hay; hay++) {
        size_t i;
        for (i = 0; i < nl; i++) {
            if (!hay[i]) return 0;
            if (tolower((unsigned char)hay[i]) != tolower((unsigned char)needle[i])) break;
        }
        if (i == nl) return 1;
    }
    return 0;
}

const cfg_function_t *cfg_function_by_name(const cfg_engine_t *e, const char *name)
{
    u32 i;

    if (!e || !e->funcs || !name || !name[0]) return NULL;
    for (i = 0; i < e->func_count; i++)
        if (strcmp(e->funcs[i].name, name) == 0) return &e->funcs[i];
    for (i = 0; i < e->func_count; i++)
        if (name_ieq(e->funcs[i].name, name)) return &e->funcs[i];
    for (i = 0; i < e->func_count; i++)
        if (name_isub(e->funcs[i].name, name)) return &e->funcs[i];
    return NULL;
}

/* ---------- lifecycle ---------- */

cfg_engine_t *cfg_create(const image_t *img)
{
    cfg_engine_t *e = (cfg_engine_t *)calloc(1, sizeof(*e));
    if (!e) return NULL;
    e->img = img;
    return e;
}

void cfg_reset(cfg_engine_t *e)
{
    u32 i, j;

    if (!e) return;
    for (i = 0; i < e->func_count; i++) {
        cfg_function_t *f = &e->funcs[i];
        for (j = 0; j < f->block_count; j++) {
            cfg_block_t *b = &f->blocks[j];
            free(b->succ);
            free(b->edges);
            free(b->pred);
        }
        for (j = 0; j < f->loop_count; j++) free(f->loops[j].blocks);
        free(f->blocks);
        free(f->loops);
        free(f->calls);
    }
    free(e->funcs);
    free(e->calls);
    free(e->roots);

    e->funcs = NULL;
    e->func_count = 0;
    e->func_cap = 0;
    e->calls = NULL;
    e->call_count = 0;
    e->call_cap = 0;
    e->roots = NULL;
    e->root_count = 0;
    e->root_cap = 0;
    e->total_blocks = 0;
    e->total_edges = 0;
    e->total_loops = 0;
    e->unreachable_blocks = 0;
    e->unreachable_funcs = 0;
    e->recursive_funcs = 0;
    e->external_calls = 0;
    e->noreturn_blocks = 0;
    e->work_budget = 0;
}

void cfg_destroy(cfg_engine_t *e)
{
    if (!e) return;
    cfg_reset(e);
    free(e);
}
