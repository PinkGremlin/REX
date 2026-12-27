/* Shared graph/BSim cache data types (included before CFG/refs/queries).  */

#define GRAPH_NODE_PAGE 65536u
#define GRAPH_EDGE_PAGE 131072u
#define GRAPH_OUT_PAGE 131072u
#define GRAPH_NAME_PAGE (2u * 1024 * 1024)
#define GRAPH_FP_PAGE 4096u
#define GRAPH_MAX_PAGES 8192u
#define GRAPH_MAX_NODES (GRAPH_NODE_PAGE * 64ull)
#define GRAPH_MAX_EDGES (GRAPH_EDGE_PAGE * 64ull)
#define GRAPH_MAX_NAME_BYTES (GRAPH_NAME_PAGE * 64ull)
#define GRAPH_MAX_FPS (GRAPH_FP_PAGE * 64ull)
#define GRAPH_MAX_SYMS 131072u
#define GRAPH_CFG_CFG_BUDGET (64ull * 1024 * 1024)
#define GRAPH_CACHE_MAX (2ull * 1024 * 1024 * 1024)
#define GRAPH_CACHE_VERSION 6

enum {
    GR_NONE = 0,
    GR_CALL,
    GR_TAIL_CALL,
    GR_JUMP,
    GR_COND_JUMP,
    GR_SWITCH_TABLE,
    GR_CODE_REF,
    GR_DATA_REF,
    GR_DATA_POINTER,
    GR_RELOC,
    GR_VTABLE_METHOD,
    GR_INDIRECT_CALL,
    GR_EH_CALL_SITE,
    GR_EH_LANDING_PAD,
    GR_EH_CLEANUP,
    GR_VIRTUAL_CALL,
    GR_VTABLE_REF,
    GR_DEPENDENCY_IMPORT,
};

typedef struct {
    uint64_t va;
    uint32_t name_off;
    uint32_t name_len;
    uint32_t in_count;
    uint32_t out_count;
    uint8_t kind;
    uint8_t pad[3];
} RefGraphNode;

typedef struct {
    uint64_t target;
    uint64_t source;
    uint64_t func;
    uint32_t info; /* role | validated<<8 | case_index<<12 | confidence<<28 */
    uint32_t reserved; /* switch entry_size or virtual slot meta */
    uint64_t aux; /* switch table base or virtual vtable address */
} RefGraphEdge;

typedef struct {
    uint64_t owner;
    uint32_t edge_idx;
    uint32_t pad;
} RefGraphOutEnt;

typedef struct {
    uint64_t off;
    uint32_t count;
    uint32_t bytes;
    uint64_t reserved;
} RefGraphPage;

typedef struct {
    char magic[8];
    uint32_t version;
    uint32_t header_size;
    uint64_t path_hash;
    uint64_t dev;
    uint64_t ino;
    uint64_t src_size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    uint64_t nnodes;
    uint64_t nedges;
    uint64_t name_bytes;
    uint64_t nodes_off;
    uint64_t edges_off;
    uint64_t outidx_off;
    uint64_t names_off;
    uint64_t file_size;
    uint64_t flags;
    uint64_t nfp;
    uint64_t page_size_nodes;
    uint64_t page_size_edges;
    uint64_t page_size_out;
    uint64_t page_size_names;
    uint64_t page_size_fps;
    uint64_t node_pages;
    uint64_t edge_pages;
    uint64_t out_pages;
    uint64_t name_pages;
    uint64_t fp_pages;
    uint64_t page_table_off;
} RefGraphCacheHdr;

typedef struct {
    int fd;
    int mapped;
    const uint8_t *map;
    size_t size;
    const RefGraphCacheHdr *hdr;
    const RefGraphPage *pages;
    uint64_t node_pages, edge_pages, out_pages, name_pages, fp_pages;
} RefGraphView;

#define SIM_LANES 24

typedef struct {
    uint32_t minh[SIM_LANES];
    uint32_t blocks;
    uint32_t insns;
    uint32_t edges;
    uint32_t calls;
    uint32_t cond_edges;
    uint32_t loops;
} SimFp;

typedef struct {
    uint64_t source_va;
    uint32_t name_off;
    uint32_t name_len;
    SimFp fp;
} SimFpRec;

static uint64_t graph_path_hash(const uint8_t *path, size_t len);
static int graph_write_all(int fd, const void *data, size_t n);
static const char *graph_role_str(uint32_t role);
static int graph_view_open(RefGraphView *v);
static int graph_view_open_path(const char *path, RefGraphView *v);
static void graph_view_close(RefGraphView *v);
static const RefGraphNode *graph_view_node_at(const RefGraphView *v, uint64_t i);
static const RefGraphEdge *graph_view_edge_at(const RefGraphView *v, uint64_t i);
static const RefGraphOutEnt *graph_view_out_at(const RefGraphView *v, uint64_t i);
static const SimFpRec *graph_view_fp_at(const RefGraphView *v, uint64_t i);
static int graph_view_name_copy(const RefGraphView *v, uint64_t off, uint64_t len,
                                char *out, size_t cap);
static void graph_cache_current_path(char *out, size_t cap);
static int graph_edge_validated(const RefGraphEdge *e);
static uint32_t graph_edge_case_index(const RefGraphEdge *e);
static const char *graph_edge_role(const RefGraphEdge *e);
