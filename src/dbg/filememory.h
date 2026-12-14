#pragma once

#include "_global.h"

// Map a PE at its preferred base (or an explicit base) and publish it as the
// static memory provider. No process is created.
bool DbgOpenStaticSession(const char* path, duint base);
void DbgCloseStaticSession();
