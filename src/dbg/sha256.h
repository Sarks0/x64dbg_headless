#pragma once

#include "_global.h"

// Lowercase hex, 64 characters, no prefix. Returns false when the file cannot be read.
bool Sha256OfFile(const char* path, char out[65]);
