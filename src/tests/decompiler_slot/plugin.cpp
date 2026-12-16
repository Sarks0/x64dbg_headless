#include <windows.h>

#include "_plugins.h"
#include "jansson/jansson_x64dbg.h"

// Optional slot behind CB_SAVEDB. It records that a decompiler can consume the
// saved database. It does not name or run a decompiler.

static void cbSaveDb(CBTYPE, void* callbackInfo)
{
    auto* info = (PLUG_CB_LOADSAVEDB*)callbackInfo;
    if(!info || !info->root)
        return;
    JSON slot = json_object();
    json_object_set_new(slot, "engine", json_null());
    json_object_set_new(info->root, "decompiler_slot", slot);
}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->pluginVersion = 1;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    strncpy_s(initStruct->pluginName, sizeof(initStruct->pluginName), "decompiler_slot", _TRUNCATE);
    _plugin_registercallback(initStruct->pluginHandle, CB_SAVEDB, cbSaveDb);
    return true;
}

extern "C" __declspec(dllexport) void plugstop()
{
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT*)
{
}
