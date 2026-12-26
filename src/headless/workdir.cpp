#include "workdir.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Serve
{
    namespace
    {
        const LONG StatusNoMoreFiles = (LONG)0x80000006;
        const LONG StatusObjectNameNotFound = (LONG)0xC0000034;
        const LONG StatusNotADirectory = (LONG)0xC0000103;
        const LONG StatusFileIsADirectory = (LONG)0xC00000BA;

        const ULONG FileOpen = 1;
        const ULONG FileCreate = 2;
        const ULONG FileDirectoryFile = 0x00000001;
        const ULONG FileSynchronousIoNonAlert = 0x00000020;
        const ULONG FileNonDirectoryFile = 0x00000040;
        const ULONG FileOpenReparsePoint = 0x00200000;
        const ULONG FileDirectoryInformation = 1;
        const ULONG ObjCaseInsensitive = 0x00000040;

        const ACCESS_MASK DirectoryAccess = FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        const ACCESS_MASK FileReadAccess = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        const ACCESS_MASK FileWriteAccess = FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
        const ULONG ShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

        struct UnicodeString
        {
            USHORT Length;
            USHORT MaximumLength;
            PWSTR Buffer;
        };

        struct ObjectAttributes
        {
            ULONG Length;
            HANDLE RootDirectory;
            UnicodeString* ObjectName;
            ULONG Attributes;
            PVOID SecurityDescriptor;
            PVOID SecurityQualityOfService;
        };

        struct IoStatus
        {
            union
            {
                LONG Status;
                PVOID Pointer;
            };
            ULONG_PTR Information;
        };

        struct DirectoryRecord
        {
            ULONG NextEntryOffset;
            ULONG FileIndex;
            LARGE_INTEGER CreationTime;
            LARGE_INTEGER LastAccessTime;
            LARGE_INTEGER LastWriteTime;
            LARGE_INTEGER ChangeTime;
            LARGE_INTEGER EndOfFile;
            LARGE_INTEGER AllocationSize;
            ULONG FileAttributes;
            ULONG FileNameLength;
            WCHAR FileName[1];
        };

        static_assert(offsetof(ObjectAttributes, RootDirectory) == sizeof(HANDLE), "OBJECT_ATTRIBUTES layout");
        static_assert(offsetof(ObjectAttributes, ObjectName) == sizeof(HANDLE) * 2, "OBJECT_ATTRIBUTES layout");
        static_assert(offsetof(DirectoryRecord, CreationTime) == 8, "FILE_DIRECTORY_INFORMATION layout");
        static_assert(offsetof(DirectoryRecord, FileAttributes) == 56, "FILE_DIRECTORY_INFORMATION layout");

        typedef LONG(NTAPI* NtCreateFileFn)(PHANDLE, ACCESS_MASK, ObjectAttributes*, IoStatus*, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
        typedef LONG(NTAPI* NtQueryDirectoryFileFn)(HANDLE, HANDLE, PVOID, PVOID, IoStatus*, PVOID, ULONG, ULONG, BOOLEAN, UnicodeString*, BOOLEAN);

        NtCreateFileFn ntCreateFile()
        {
            static NtCreateFileFn function = (NtCreateFileFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateFile");
            return function;
        }

        NtQueryDirectoryFileFn ntQueryDirectoryFile()
        {
            static NtQueryDirectoryFileFn function = (NtQueryDirectoryFileFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryDirectoryFile");
            return function;
        }

        bool succeeded(LONG status)
        {
            return status >= 0;
        }

        std::string statusText(const char* what, LONG status)
        {
            char buffer[96];
            sprintf_s(buffer, "%s (status %08lX)", what, (unsigned long)status);
            return buffer;
        }

        // True when the handle is a junction or symlink. A query that fails is
        // treated as a link so the caller does not use a handle it could not classify.
        bool isReparsePoint(HANDLE handle)
        {
            FILE_ATTRIBUTE_TAG_INFO tag = {};
            if(GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag)))
                return (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            BY_HANDLE_FILE_INFORMATION info = {};
            if(!GetFileInformationByHandle(handle, &info))
                return true;
            return (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }

        WorkStatus rejectLink(HANDLE handle, std::string & error)
        {
            CloseHandle(handle);
            error = "the path leaves the work directory through a link";
            return WorkStatus::Link;
        }

        WorkStatus createRelative(HANDLE parent, const std::wstring & name, ACCESS_MASK access, ULONG disposition, ULONG options, HANDLE & out, LONG & status, std::string & error)
        {
            auto create = ntCreateFile();
            if(create == nullptr)
            {
                error = "NtCreateFile is not available";
                return WorkStatus::Failed;
            }
            UnicodeString objectName;
            objectName.Length = (USHORT)(name.size() * sizeof(wchar_t));
            objectName.MaximumLength = objectName.Length;
            objectName.Buffer = const_cast<wchar_t*>(name.c_str());
            ObjectAttributes attributes = {};
            attributes.Length = sizeof(attributes);
            attributes.RootDirectory = parent;
            attributes.ObjectName = &objectName;
            attributes.Attributes = ObjCaseInsensitive;
            IoStatus io = {};
            out = nullptr;
            status = create(&out, access, &attributes, &io, nullptr, FILE_ATTRIBUTE_NORMAL, ShareAll, disposition, options, nullptr, 0);
            if(!succeeded(status))
                out = nullptr;
            return WorkStatus::Ok;
        }

        WorkStatus openChild(HANDLE parent, const std::wstring & name, bool directory, bool create, bool truncate, HANDLE & out, std::string & error)
        {
            if(name.empty() || name.find(L'\\') != std::wstring::npos || name == L"." || name == L"..")
            {
                error = "an empty, '.' or '..' path component is not allowed";
                return WorkStatus::Failed;
            }
            ACCESS_MASK access = directory ? DirectoryAccess : (create || truncate ? FileWriteAccess : FileReadAccess);
            ULONG options = FileSynchronousIoNonAlert | FileOpenReparsePoint | (directory ? FileDirectoryFile : FileNonDirectoryFile);
            LONG status = 0;
            WorkStatus opened = createRelative(parent, name, access, FileOpen, options, out, status, error);
            if(opened != WorkStatus::Ok)
                return opened;
            if(succeeded(status))
            {
                if(isReparsePoint(out))
                    return rejectLink(out, error);
                if(!directory && truncate)
                {
                    LARGE_INTEGER zero = {};
                    if(!SetFilePointerEx(out, zero, nullptr, FILE_BEGIN) || !SetEndOfFile(out))
                    {
                        CloseHandle(out);
                        out = nullptr;
                        error = "could not truncate the file (error " + std::to_string(GetLastError()) + ")";
                        return WorkStatus::Failed;
                    }
                }
                return WorkStatus::Ok;
            }
            if(status == (directory ? StatusNotADirectory : StatusFileIsADirectory))
            {
                error = directory ? "no such directory" : "no such file";
                return WorkStatus::NotFound;
            }
            if(status != StatusObjectNameNotFound)
            {
                error = statusText(directory ? "could not open the directory" : "could not open the file", status);
                return WorkStatus::Failed;
            }
            if(!create)
            {
                error = directory ? "no such directory" : "no such file";
                return WorkStatus::NotFound;
            }
            access = directory ? DirectoryAccess : FileWriteAccess;
            opened = createRelative(parent, name, access, FileCreate, options, out, status, error);
            if(opened != WorkStatus::Ok)
                return opened;
            if(!succeeded(status))
            {
                error = statusText(directory ? "could not create the directory" : "could not create the file", status);
                return WorkStatus::Failed;
            }
            if(isReparsePoint(out))
                return rejectLink(out, error);
            return WorkStatus::Ok;
        }

        // writeExisting needs a writable handle without creating or truncating.
        WorkStatus openWritable(HANDLE parent, const std::wstring & name, HANDLE & out, std::string & error)
        {
            ULONG options = FileSynchronousIoNonAlert | FileOpenReparsePoint | FileNonDirectoryFile;
            LONG status = 0;
            WorkStatus opened = createRelative(parent, name, FileWriteAccess, FileOpen, options, out, status, error);
            if(opened != WorkStatus::Ok)
                return opened;
            if(!succeeded(status))
            {
                if(status == StatusObjectNameNotFound || status == StatusFileIsADirectory)
                {
                    error = "no such file";
                    return WorkStatus::NotFound;
                }
                error = statusText("could not open the file", status);
                return WorkStatus::Failed;
            }
            if(isReparsePoint(out))
                return rejectLink(out, error);
            return WorkStatus::Ok;
        }

        std::vector<std::wstring> componentsOf(const std::wstring & relative)
        {
            std::vector<std::wstring> components;
            size_t start = 0;
            while(start <= relative.size())
            {
                size_t slash = relative.find(L'\\', start);
                if(slash == std::wstring::npos)
                    slash = relative.size();
                components.push_back(relative.substr(start, slash - start));
                if(slash == relative.size())
                    break;
                start = slash + 1;
            }
            return components;
        }
    }

    WorkStatus OpenInWorkDir(const std::wstring & workDir, const std::wstring & relative, WorkTarget target, HANDLE & handle, std::string & error)
    {
        handle = nullptr;
        if(workDir.empty())
        {
            error = "file and run methods need serve --workdir";
            return WorkStatus::Failed;
        }
        HANDLE current = CreateFileW(workDir.c_str(), DirectoryAccess,
                                     ShareAll, nullptr, OPEN_EXISTING,
                                     FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if(current == INVALID_HANDLE_VALUE)
        {
            error = "could not open the work directory (error " + std::to_string(GetLastError()) + ")";
            return WorkStatus::Failed;
        }
        if(isReparsePoint(current))
            return rejectLink(current, error);

        if(relative.empty())
        {
            if(target != WorkTarget::OpenDirectory && target != WorkTarget::CreateDirectory)
            {
                CloseHandle(current);
                error = "a path is required";
                return WorkStatus::Failed;
            }
            handle = current;
            return WorkStatus::Ok;
        }

        std::vector<std::wstring> components = componentsOf(relative);
        for(size_t i = 0; i < components.size(); i++)
        {
            bool last = i + 1 == components.size();
            bool directory = !last || target == WorkTarget::OpenDirectory || target == WorkTarget::CreateDirectory;
            bool create = !last ? (target == WorkTarget::WriteNew || target == WorkTarget::CreateDirectory)
                          : (target == WorkTarget::WriteNew || target == WorkTarget::CreateDirectory);
            HANDLE child = nullptr;
            WorkStatus status;
            if(last && target == WorkTarget::WriteExisting)
                status = openWritable(current, components[i], child, error);
            else
                status = openChild(current, components[i], directory, create, last && target == WorkTarget::WriteNew, child, error);
            CloseHandle(current);
            if(status != WorkStatus::Ok)
                return status;
            current = child;
        }
        handle = current;
        return WorkStatus::Ok;
    }

    WorkStatus OpenAbsoluteNoFollow(const std::wstring & path, WorkTarget target, HANDLE & handle, std::string & error)
    {
        handle = nullptr;
        wchar_t full[MAX_PATH * 2] = L"";
        DWORD length = GetFullPathNameW(path.c_str(), _countof(full), full, nullptr);
        if(length == 0 || length >= _countof(full))
        {
            error = "could not resolve the output path";
            return WorkStatus::Failed;
        }
        // A drive path "C:\dir\file". The root is "C:\"; the rest is relative.
        if(length < 3 || full[1] != L':' || full[2] != L'\\')
        {
            error = "the output path is not a drive path";
            return WorkStatus::Failed;
        }
        std::wstring root(full, 3);
        std::wstring relative = length > 3 ? std::wstring(full + 3) : std::wstring();
        while(!relative.empty() && relative.back() == L'\\')
            relative.pop_back();
        return OpenInWorkDir(root, relative, target, handle, error);
    }

    namespace
    {
        bool gRunOutputNoFollow = false;
    }

    void SetRunOutputNoFollow(bool enabled)
    {
        gRunOutputNoFollow = enabled;
    }

    bool RunOutputNoFollow()
    {
        return gRunOutputNoFollow;
    }

    HANDLE CreateOutputFile(const wchar_t* path)
    {
        if(!gRunOutputNoFollow)
            return CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        HANDLE handle = nullptr;
        std::string error;
        if(OpenAbsoluteNoFollow(path, WorkTarget::WriteNew, handle, error) != WorkStatus::Ok)
            return INVALID_HANDLE_VALUE;
        return handle;
    }

    bool CreateOutputDirectory(const wchar_t* path)
    {
        if(!gRunOutputNoFollow)
            return CreateDirectoryW(path, nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
        HANDLE handle = nullptr;
        std::string error;
        WorkStatus status = OpenAbsoluteNoFollow(path, WorkTarget::CreateDirectory, handle, error);
        if(status != WorkStatus::Ok)
            return false;
        CloseHandle(handle);
        return true;
    }

    WorkStatus ListWorkDirectory(HANDLE directory, size_t cap, std::vector<WorkEntry> & entries, bool & truncated, std::string & error)
    {
        entries.clear();
        truncated = false;
        auto query = ntQueryDirectoryFile();
        if(query == nullptr)
        {
            error = "NtQueryDirectoryFile is not available";
            return WorkStatus::Failed;
        }
        std::vector<BYTE> buffer(64 * 1024);
        BOOLEAN restart = TRUE;
        while(entries.size() < cap)
        {
            IoStatus io = {};
            LONG status = query(directory, nullptr, nullptr, nullptr, &io, buffer.data(), (ULONG)buffer.size(), FileDirectoryInformation, FALSE, nullptr, restart);
            restart = FALSE;
            if(status == StatusNoMoreFiles)
                return WorkStatus::Ok;
            if(!succeeded(status))
            {
                error = statusText("could not list the directory", status);
                return WorkStatus::Failed;
            }
            if(io.Information == 0)
                return WorkStatus::Ok;
            ULONG available = (ULONG)io.Information;
            BYTE* cursor = buffer.data();
            while(entries.size() < cap)
            {
                if(cursor < buffer.data() || (size_t)(cursor - buffer.data()) + sizeof(ULONG) > available)
                    break;
                auto record = (DirectoryRecord*)cursor;
                size_t offset = (size_t)(cursor - buffer.data());
                if(offset + offsetof(DirectoryRecord, FileName) + record->FileNameLength > available)
                    break;
                std::wstring name(record->FileName, record->FileNameLength / sizeof(wchar_t));
                if(name != L"." && name != L"..")
                {
                    WorkEntry entry;
                    entry.name = name;
                    entry.reparse = (record->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    entry.directory = (record->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    entry.size = (uint64_t)record->EndOfFile.QuadPart;
                    entries.push_back(entry);
                }
                if(record->NextEntryOffset == 0)
                    break;
                if(record->NextEntryOffset > available - offset)
                    break;
                cursor += record->NextEntryOffset;
            }
            if(entries.size() >= cap)
            {
                truncated = true;
                return WorkStatus::Ok;
            }
        }
        return WorkStatus::Ok;
    }
}
