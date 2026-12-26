#pragma once

// Opens a path under a work directory without following NTFS junctions or
// symlinks. A reparse point anywhere in the path is refused: the handle never
// refers to a location outside the directory. Windows only.

#include <string>
#include <vector>

#ifndef _WIN32
#error "workdir.h is the Windows work-directory opener"
#endif

#include <windows.h>

namespace Serve
{
    enum class WorkTarget
    {
        ReadFile,       // an existing file
        WriteNew,       // create or truncate a file; missing parents are created
        WriteExisting,  // an existing file, opened for write
        OpenDirectory,  // an existing directory; an empty relative path is the work directory
        CreateDirectory // a directory, created along with any missing parent
    };

    enum class WorkStatus
    {
        Ok,
        NotFound,
        Link,  // a junction or symlink would have left the work directory
        Failed
    };

    // relative is '\' separated, with no "." or ".." components. Empty is the
    // work directory itself and is only valid for OpenDirectory and CreateDirectory.
    WorkStatus OpenInWorkDir(const std::wstring & workDir, const std::wstring & relative, WorkTarget target, HANDLE & handle, std::string & error);

    struct WorkEntry
    {
        std::wstring name;
        bool directory = false;
        bool reparse = false;
        uint64_t size = 0;
    };

    // One directory, not including "." and "..". cap is the maximum number of
    // entries returned; truncated is set when another entry remained.
    WorkStatus ListWorkDirectory(HANDLE directory, size_t cap, std::vector<WorkEntry> & entries, bool & truncated, std::string & error);

    // An absolute Win32 path. The drive root is opened, then each component is
    // opened from the previous handle. A junction or symlink fails with Link.
    WorkStatus OpenAbsoluteNoFollow(const std::wstring & path, WorkTarget target, HANDLE & handle, std::string & error);

    // While set, CreateOutputFile and CreateOutputDirectory refuse reparse points.
    // While clear, they are CreateFileW(CREATE_ALWAYS) and CreateDirectoryW.
    void SetRunOutputNoFollow(bool enabled);
    bool RunOutputNoFollow();
    HANDLE CreateOutputFile(const wchar_t* path);
    bool CreateOutputDirectory(const wchar_t* path);
}
