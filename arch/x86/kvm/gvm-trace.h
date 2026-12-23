/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM gvm
#if !defined(_GVM_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _GVM_TRACE_H
#include <linux/tracepoint.h>
TRACE_EVENT(gvm_dsm_request,
 TP_PROTO(int node, u64 gfn, int write, int initial),
 TP_ARGS(node, gfn, write, initial),
 TP_STRUCT__entry(
  __field(int, node)
  __field(u64, gfn)
  __field(int, write)
  __field(int, initial)
 ),
 TP_fast_assign(
  __entry->node = node;
  __entry->gfn = gfn;
  __entry->write = write;
  __entry->initial = initial;
 ),
 TP_printk("node=%d gfn=%llu write=%d initial=%d", __entry->node, __entry->gfn, __entry->write, __entry->initial)
);
#endif
#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE gvm-trace
#include <trace/define_trace.h>
