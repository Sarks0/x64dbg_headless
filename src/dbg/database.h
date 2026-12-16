#ifndef _DATABASE_H
#define _DATABASE_H

#include "_global.h"

enum class DbLoadSaveType
{
    CommandLine,
    DebugData,
    All
};

bool DbSave(DbLoadSaveType saveType, const char* dbfile = nullptr, bool disablecompression = false);
void DbLoad(DbLoadSaveType loadType, const char* dbfile = nullptr);
void DbClose();
void DbClear(bool terminating = false);
void DbSetPath(const char* Directory, const char* ModulePath);
// Write path, base, and sha256 of the debugged image on save (headless batch only).
void DbSetSaveImageIdentity(bool enabled);
// Use this database file for the next sessions instead of one derived from the
// module name (headless run). nullptr or "" restores the default.
void DbSetPathOverride(const char* path);
bool DbCheckHash(duint currentHash);
duint DbGetHash();

#endif // _DATABASE_H