/* REX static analysis engine.
   The implementation is kept as a unity build split by subsystem under
   src/native/analysis/ so cross-subsystem helpers stay inlinable without
   introducing cross-translation-unit call overhead on hot paths. */

#include "analysis/00_compress.inc"
#include "analysis/01_core.inc"
#include "analysis/02_metadata.inc"
#include "analysis/03_unwind_plt.inc"
#include "analysis/04_functions.inc"
#include "analysis/04_graph_types.inc"
#include "analysis/05_cfg.inc"
#include "analysis/06_demangle_emit.inc"
#include "analysis/17_ir.inc"
#include "analysis/07_function_queries.inc"
#include "analysis/08_refs_rtti_sig.inc"
#include "analysis/09_bytes_search.inc"
#include "analysis/10_debug_line.inc"
#include "analysis/11_dwarf.inc"
#include "analysis/18_indirect.inc"
#include "analysis/12_decompiler.inc"
#include "analysis/14_libs.inc"
#include "analysis/15_similar.inc"
#include "analysis/16_graph.inc"
#include "analysis/19_formats.inc"
#include "analysis/20_features.inc"
#include "analysis/21_runtime.inc"
#include "analysis/13_dispatcher.inc"
