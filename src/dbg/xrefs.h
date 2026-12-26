#ifndef _XREFS_H
#define _XREFS_H

#include "_global.h"
#include "jansson/jansson_x64dbg.h"

struct XrefEdgeView
{
    duint target = 0;
    duint from = 0;
    XREFTYPE type = XREF_NONE;
};

bool XrefAdd(duint Address, duint From);
void XrefEnumerate(std::vector<XrefEdgeView> & edges);
duint XrefAddMulti(const XREF_EDGE* Edges, duint Count);
bool XrefGet(duint Address, XREF_INFO* List);
duint XrefGetCount(duint Address);
XREFTYPE XrefGetType(duint Address);
bool XrefDeleteAll(duint Address);
void XrefDelRange(duint Start, duint End);
void XrefCacheSave(JSON Root);
void XrefCacheLoad(JSON Root);
void XrefClear(bool Terminating);

#endif // _FUNCTION_H