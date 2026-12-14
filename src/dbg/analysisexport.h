#pragma once

#include "_global.h"

struct json_t;

// Write schema x64dbg-headless/1 for the main module. mode is "static" or "suspended".
bool AnalysisExportWrite(const char* path, const char* mode);
bool AnalysisExportWriteDatabase(const char* path, json_t* database);
