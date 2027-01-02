#ifndef PEELF_ANALYSIS_CFG_CFG_H
#define PEELF_ANALYSIS_CFG_CFG_H

#include "analysis/image.h"
#include "arch/arch.h"
#include "types.h"

#include <stdio.h>

/* Control-flow graph engine.
 *
 * One CFG is built per discovered function.  The build pass sweeps each
 * function linearly, discovers basic-block leaders (branch targets, the
 * fallthrough after a terminator, jump-table entries) and records every edge
 * together with the reason it exists.  An analysis pass then computes
 * reachability, dominators, post-dominators, natural loops, loop nesting and
 * the classic complexity metrics so consumers do not have to walk the graph
 * again for the usual questions.  A final pass links functions through their
 * call sites, giving an interprocedural call graph.
 */

#define CFG_INVALID_BLOCK ((u32)0xFFFFFFFFu)
#define CFG_INVALID_FUNC  ((u32)0xFFFFFFFFu)

/* Why an edge exists.  Every entry in a block's edge table carries one. */
typedef enum {
    CFG_EDGE_FALLTHROUGH = 0,  /* sequential flow into the next block      */
    CFG_EDGE_TAKEN,            /* conditional branch taken                 */
    CFG_EDGE_JUMP,             /* unconditional direct branch              */
    CFG_EDGE_INDIRECT,         /* resolved jump-table / indirect target    */
    CFG_EDGE_BACK              /* back edge: target dominates the source   */
} cfg_edge_kind_t;

/* How a block ends. */
typedef enum {
    CFG_TERM_NONE = 0,   /* runs into the next block                */
    CFG_TERM_JUMP,       /* unconditional direct branch             */
    CFG_TERM_COND,       /* conditional branch                      */
    CFG_TERM_RET,        /* return / trap                           */
    CFG_TERM_INDIRECT,   /* indirect branch (register / switch)     */
    CFG_TERM_INVALID,    /* undecodable bytes                       */
    CFG_TERM_NORETURN    /* ends at a call that never returns       */
} cfg_term_t;

typedef struct cfg_edge {
    u64 addr;   /* successor address as encoded in the instruction */
    u32 block;  /* resolved block index, CFG_INVALID_BLOCK if external */
    u8 kind;    /* cfg_edge_kind_t */
} cfg_edge_t;

typedef struct cfg_block {
    u64 start;
    u64 end;
    u32 insn_count;
    u32 data_count;      /* undecodable "db" placeholders inside the block */

    /* Resolved successors, kept flat because every consumer (graph view,
     * exporters, analyses) walks them in order. */
    u32 *succ;
    u32 succ_count;
    u32 succ_cap;

    /* Full edge information, parallel to succ after resolution. */
    cfg_edge_t *edges;
    u32 edge_count;
    u32 edge_cap;

    u32 *pred;
    u32 pred_count;
    u32 pred_cap;

    u32 index;                  /* own index inside the function            */
    u32 idom;                   /* immediate dominator or CFG_INVALID_BLOCK */
    u32 ipdom;                  /* immediate post-dominator                 */
    u32 depth;                  /* dominator tree depth                     */
    u32 rpo;                    /* reverse postorder number                 */
    u32 loop_depth;             /* number of natural loops containing it    */
    u32 loop_header;            /* innermost loop header, INVALID if none   */
    u32 term;                   /* cfg_term_t                               */
    u32 call_count;             /* call instructions inside the block       */

    int is_entry;
    int is_exit;                /* ends in a return / unresolvable branch   */
    int reachable;              /* reachable from the function entry        */
    int has_data;               /* contains non-instruction bytes           */
} cfg_block_t;

/* A natural loop: one header plus every block that can reach a latch without
 * passing through the header again. */
typedef struct cfg_loop {
    u32 header;
    u32 *blocks;
    u32 block_count;
    u32 block_cap;
    u32 depth;                  /* nesting level, 1 = outermost */
} cfg_loop_t;

/* One call site.  caller/callee are function indices once the call graph is
 * built; callee stays CFG_INVALID_FUNC for external or indirect calls. */
typedef struct cfg_call_edge {
    u32 caller;
    u32 callee;
    u64 site;
    u64 target;
} cfg_call_edge_t;

typedef struct cfg_function {
    u64 entry;
    u64 end;            /* exclusive upper bound of the function */
    char name[192];

    cfg_block_t *blocks;
    u32 block_count;
    u32 block_cap;

    cfg_loop_t *loops;
    u32 loop_count;
    u32 loop_cap;

    cfg_call_edge_t *calls;   /* call sites inside this function */
    u32 call_count;
    u32 call_cap;

    u32 edge_count;        /* internal (block-to-block) edges */
    u32 insn_count;
    u32 cyclomatic;        /* E - N + 2, minimum 1 */
    u32 reachable_count;
    u32 unreachable_count;
    u32 exit_count;
    u32 max_loop_depth;
    u32 callee_count;      /* distinct internal callees */
    u32 caller_count;      /* distinct internal callers */
    int is_recursive;      /* directly calls itself */
    int has_indirect;      /* contains an unresolved indirect branch */
    int has_noreturn;      /* contains a call that never returns */
} cfg_function_t;

typedef struct cfg_engine {
    const image_t *img;
    const arch_decoder_t *dec;

    cfg_function_t *funcs;
    u32 func_count;
    u32 func_cap;

    cfg_call_edge_t *calls;   /* whole-image call graph */
    u32 call_count;
    u32 call_cap;

    u32 *roots;               /* functions with no known caller */
    u32 root_count;
    u32 root_cap;

    u32 total_blocks;
    u32 total_edges;
    u32 total_loops;
    u32 unreachable_blocks;
    u32 unreachable_funcs;
    u32 recursive_funcs;
    u32 external_calls;
    u32 noreturn_blocks;      /* blocks that end at a non-returning call */
    u64 work_budget;          /* decode steps left while building */
} cfg_engine_t;

/* Lifecycle.  cfg_analyze may be called again; the previous results are
 * released first. */
cfg_engine_t *cfg_create(const image_t *img);
int cfg_analyze(cfg_engine_t *e);
void cfg_reset(cfg_engine_t *e);
void cfg_destroy(cfg_engine_t *e);

/* Lookups.  Functions are kept sorted by entry address. */
const cfg_function_t *cfg_function_by_entry(const cfg_engine_t *e, u64 entry);
const cfg_function_t *cfg_function_at(const cfg_engine_t *e, u64 addr);
const cfg_function_t *cfg_function_by_name(const cfg_engine_t *e, const char *name);
const cfg_block_t *cfg_block_at(const cfg_function_t *f, u64 addr);

/* Reporting. */
void cfg_print_summary(const cfg_engine_t *e, FILE *out);
void cfg_print_stats(const cfg_engine_t *e, FILE *out);
/* Detailed block/edge/dominator/loop dump.  show_insns re-decodes and prints
 * the instructions of every block. */
void cfg_print_function(const cfg_engine_t *e, const cfg_function_t *f,
                        FILE *out, int show_insns);
void cfg_export_dot(const cfg_engine_t *e, FILE *out);
int cfg_export_json(const cfg_engine_t *e, FILE *out);

#endif
