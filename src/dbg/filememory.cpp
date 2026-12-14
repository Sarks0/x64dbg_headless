#include "filememory.h"

#include "bridgemain.h"
#include "console.h"
#include "database.h"
#include "debugger.h"
#include "memory.h"
#include "memoryprovider.h"
#include "module.h"
#include "stringutils.h"
#include "threading.h"

#include <algorithm>
#include <vector>

namespace
{
    struct MappedSection
    {
        duint addr = 0;
        duint size = 0;
        DWORD protect = PAGE_NOACCESS;
    };

    class FileMemoryProvider : public IMemoryProvider
    {
    public:
        bool load(const std::vector<uint8_t> & file, duint baseOverride, String & error);
        void clear();

        duint imageBase() const
        {
            return mBase;
        }
        duint imageSize() const
        {
            return (duint)mImage.size();
        }
        duint entry() const
        {
            return mEntry;
        }

        bool read(duint addr, void* dest, duint size, duint* bytesRead) override;
        bool write(duint addr, const void* src, duint size, duint* bytesWritten) override;
        bool query(duint addr, MEMORY_BASIC_INFORMATION* info) override;
        ProviderMode mode() const override
        {
            return ProviderMode::Static;
        }

    private:
        bool applyRelocations(int64_t delta, String & error);
        const MappedSection* sectionAt(duint addr) const;

        duint mBase = 0;
        duint mEntry = 0;
        std::vector<uint8_t> mImage;
        std::vector<MappedSection> mSections;
    };

    FileMemoryProvider gFile;
    bool gOpen = false;

    bool readFileBytes(const wchar_t* path, std::vector<uint8_t> & file, String & error)
    {
        HANDLE hFile = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if(hFile == INVALID_HANDLE_VALUE)
        {
            error = "Could not open file!";
            return false;
        }
        LARGE_INTEGER size;
        if(!GetFileSizeEx(hFile, &size) || size.QuadPart <= 0 || size.QuadPart > 0x20000000)
        {
            CloseHandle(hFile);
            error = "File is empty or larger than the static mapper allows.";
            return false;
        }
        file.resize((size_t)size.QuadPart);
        DWORD total = 0;
        bool ok = true;
        while(total < file.size())
        {
            DWORD chunk = 0;
            DWORD request = (DWORD)std::min<size_t>(file.size() - total, 1 << 20);
            if(!ReadFile(hFile, file.data() + total, request, &chunk, nullptr) || chunk == 0)
            {
                error = "Could not read file!";
                ok = false;
                break;
            }
            total += chunk;
        }
        CloseHandle(hFile);
        return ok;
    }

    DWORD sectionProtect(DWORD characteristics)
    {
        if((characteristics & IMAGE_SCN_MEM_READ) == 0)
            return PAGE_NOACCESS;
        DWORD protect = (characteristics & IMAGE_SCN_MEM_WRITE) ? PAGE_READWRITE : PAGE_READONLY;
        if(characteristics & IMAGE_SCN_MEM_EXECUTE)
            protect <<= 4;
        return protect;
    }

    const MappedSection* FileMemoryProvider::sectionAt(duint addr) const
    {
        for(const auto & section : mSections)
        {
            if(addr >= section.addr && addr < section.addr + section.size)
                return &section;
        }
        return nullptr;
    }

    bool FileMemoryProvider::applyRelocations(int64_t delta, String & error)
    {
        if(delta == 0)
            return true;
        if(mImage.size() < sizeof(IMAGE_DOS_HEADER))
        {
            error = "Image is too small to relocate.";
            return false;
        }
        auto dos = (PIMAGE_DOS_HEADER)mImage.data();
        auto nt = (PIMAGE_NT_HEADERS)(mImage.data() + dos->e_lfanew);
        auto & dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if(dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_BASE_RELOCATION))
            return true;
        if((uint64_t)dir.VirtualAddress + dir.Size > mImage.size())
        {
            error = "Relocation directory is outside the image.";
            return false;
        }
        auto cursor = dir.VirtualAddress;
        auto end = dir.VirtualAddress + dir.Size;
        while(cursor + sizeof(IMAGE_BASE_RELOCATION) <= end)
        {
            auto block = (PIMAGE_BASE_RELOCATION)(mImage.data() + cursor);
            if(block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || cursor + block->SizeOfBlock > end)
                break;
            auto count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto entries = (WORD*)(block + 1);
            for(DWORD i = 0; i < count; i++)
            {
                WORD type = entries[i] >> 12;
                WORD offset = entries[i] & 0xFFF;
                uint64_t rva = (uint64_t)block->VirtualAddress + offset;
                if(rva >= mImage.size())
                    continue;
                auto patch = mImage.data() + rva;
                if(type == IMAGE_REL_BASED_ABSOLUTE)
                    continue;
                if(type == IMAGE_REL_BASED_HIGHLOW)
                {
                    if(rva + sizeof(DWORD) > mImage.size())
                        continue;
                    DWORD value = 0;
                    memcpy(&value, patch, sizeof(value));
                    value += (DWORD)delta;
                    memcpy(patch, &value, sizeof(value));
                }
                else if(type == IMAGE_REL_BASED_DIR64)
                {
                    if(rva + sizeof(uint64_t) > mImage.size())
                        continue;
                    uint64_t value = 0;
                    memcpy(&value, patch, sizeof(value));
                    value += (uint64_t)delta;
                    memcpy(patch, &value, sizeof(value));
                }
                else
                {
                    error = "Unsupported relocation type.";
                    return false;
                }
            }
            cursor += block->SizeOfBlock;
        }
        return true;
    }

    bool FileMemoryProvider::load(const std::vector<uint8_t> & file, duint baseOverride, String & error)
    {
        clear();
        if(file.size() < sizeof(IMAGE_DOS_HEADER))
        {
            error = "File is too small to be a PE.";
            return false;
        }
        auto dos = (PIMAGE_DOS_HEADER)file.data();
        if(dos->e_magic != IMAGE_DOS_SIGNATURE)
        {
            error = "Invalid DOS header.";
            return false;
        }
        if((uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > file.size())
        {
            error = "PE header is outside the file.";
            return false;
        }
        auto nt = (PIMAGE_NT_HEADERS)(file.data() + dos->e_lfanew);
        if(nt->Signature != IMAGE_NT_SIGNATURE)
        {
            error = "Invalid PE header.";
            return false;
        }
#ifdef _WIN64
        if(nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
#else
        if(nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386)
#endif
        {
            error = "Static mode analyses an image of the same architecture as this build.";
            return false;
        }
        auto preferred = (duint)nt->OptionalHeader.ImageBase;
        auto sizeOfImage = (duint)nt->OptionalHeader.SizeOfImage;
        if(sizeOfImage == 0 || sizeOfImage > 0x20000000)
        {
            error = "SizeOfImage is empty or larger than the static mapper allows.";
            return false;
        }
        mBase = baseOverride ? baseOverride : preferred;
        mEntry = mBase + (duint)nt->OptionalHeader.AddressOfEntryPoint;
        mImage.assign(sizeOfImage, 0);

        auto headerBytes = std::min<duint>((duint)nt->OptionalHeader.SizeOfHeaders, (duint)file.size());
        headerBytes = std::min(headerBytes, sizeOfImage);
        memcpy(mImage.data(), file.data(), headerBytes);
        if(headerBytes)
        {
            MappedSection header;
            header.addr = mBase;
            header.size = headerBytes;
            header.protect = PAGE_READONLY;
            mSections.push_back(header);
        }

        auto section = IMAGE_FIRST_SECTION(nt);
        for(WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, section++)
        {
            uint64_t sectionEnd = (uint64_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) + (uint64_t)(i + 1) * sizeof(IMAGE_SECTION_HEADER);
            if(sectionEnd > file.size())
            {
                error = "Section table is outside the file.";
                return false;
            }
            duint virtualSize = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
            if(virtualSize == 0)
                continue;
            if((uint64_t)section->VirtualAddress + virtualSize > sizeOfImage)
                virtualSize = sizeOfImage > section->VirtualAddress ? sizeOfImage - section->VirtualAddress : 0;
            if(virtualSize == 0)
                continue;
            duint rawSize = section->SizeOfRawData;
            if((uint64_t)section->PointerToRawData + rawSize > file.size())
                rawSize = section->PointerToRawData < file.size() ? (duint)file.size() - section->PointerToRawData : 0;
            duint copySize = std::min(rawSize, virtualSize);
            if(copySize && section->PointerToRawData)
                memcpy(mImage.data() + section->VirtualAddress, file.data() + section->PointerToRawData, copySize);

            MappedSection mapped;
            mapped.addr = mBase + section->VirtualAddress;
            mapped.size = virtualSize;
            mapped.protect = sectionProtect(section->Characteristics);
            mSections.push_back(mapped);
        }

        int64_t delta = (int64_t)mBase - (int64_t)preferred;
        if(!applyRelocations(delta, error))
        {
            clear();
            return false;
        }
        // The on-disk header still says the preferred base. Point it at the mapped base
        // so a later reader of the in-memory image sees the base MemRead returns.
        if(delta != 0 && mImage.size() >= sizeof(IMAGE_DOS_HEADER))
        {
            auto mappedDos = (PIMAGE_DOS_HEADER)mImage.data();
            auto mappedNt = (PIMAGE_NT_HEADERS)(mImage.data() + mappedDos->e_lfanew);
            mappedNt->OptionalHeader.ImageBase = mBase;
        }
        return true;
    }

    void FileMemoryProvider::clear()
    {
        mBase = 0;
        mEntry = 0;
        mImage.clear();
        mSections.clear();
    }

    bool FileMemoryProvider::read(duint addr, void* dest, duint size, duint* bytesRead)
    {
        if(!dest || !size)
            return false;
        duint copied = 0;
        auto out = (uint8_t*)dest;
        while(copied < size)
        {
            if(addr < mBase || addr >= mBase + mImage.size())
                break;
            duint offset = addr - mBase;
            duint chunk = std::min(size - copied, (duint)mImage.size() - offset);
            memcpy(out + copied, mImage.data() + offset, chunk);
            copied += chunk;
            addr += chunk;
        }
        if(bytesRead)
            *bytesRead = copied;
        return copied == size;
    }

    bool FileMemoryProvider::write(duint addr, const void* src, duint size, duint* bytesWritten)
    {
        if(!src || !size)
            return false;
        if(addr < mBase || addr >= mBase + mImage.size() || size > (mBase + mImage.size()) - addr)
        {
            if(bytesWritten)
                *bytesWritten = 0;
            return false;
        }
        memcpy(mImage.data() + (addr - mBase), src, size);
        if(bytesWritten)
            *bytesWritten = size;
        return true;
    }

    bool FileMemoryProvider::query(duint addr, MEMORY_BASIC_INFORMATION* info)
    {
        if(!info || mImage.empty())
            return false;
        memset(info, 0, sizeof(*info));
        duint imageEnd = mBase + (duint)mImage.size();
        if(addr >= imageEnd)
            return false;
        if(addr < mBase)
        {
            info->BaseAddress = (PVOID)addr;
            info->RegionSize = mBase - addr;
            info->State = MEM_FREE;
            return true;
        }

        const MappedSection* next = nullptr;
        for(const auto & section : mSections)
        {
            if(addr >= section.addr && addr < section.addr + section.size)
            {
                info->BaseAddress = (PVOID)section.addr;
                info->AllocationBase = (PVOID)mBase;
                info->RegionSize = section.size;
                info->State = MEM_COMMIT;
                info->Protect = section.protect;
                info->AllocationProtect = section.protect;
                info->Type = MEM_IMAGE;
                return true;
            }
            if(section.addr > addr && (next == nullptr || section.addr < next->addr))
                next = &section;
        }

        duint holeEnd = next ? next->addr : imageEnd;
        info->BaseAddress = (PVOID)addr;
        // Snap back to the end of the previous section when the query lands in a hole.
        for(const auto & section : mSections)
        {
            duint end = section.addr + section.size;
            if(end <= addr && end > (duint)info->BaseAddress)
                info->BaseAddress = (PVOID)end;
        }
        if((duint)info->BaseAddress >= holeEnd)
            return false;
        info->AllocationBase = (PVOID)mBase;
        info->RegionSize = holeEnd - (duint)info->BaseAddress;
        info->State = MEM_RESERVE;
        info->Type = MEM_IMAGE;
        return true;
    }
}

bool DbgOpenStaticSession(const char* path, duint base)
{
    if(!path || !*path)
        return false;
    if(hDebugLoopThread || (fdProcessInfo && fdProcessInfo->hProcess))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "A process is already being debugged."));
        return false;
    }
    if(gOpen)
        DbgCloseStaticSession();

    String error;
    auto wide = StringUtils::Utf8ToUtf16(path);
    std::vector<uint8_t> file;
    if(!readFileBytes(wide.c_str(), file, error) || !gFile.load(file, base, error))
    {
        dputs(error.c_str());
        gFile.clear();
        return false;
    }

    wchar_t fullPath[MAX_PATH] = L"";
    auto widePath = StringUtils::Utf8ToUtf16(path);
    DWORD fullLen = GetFullPathNameW(widePath.c_str(), _countof(fullPath), fullPath, nullptr);
    String fullUtf8 = fullLen ? StringUtils::Utf16ToUtf8(fullPath) : String(path);

    MemSetProvider(&gFile);
    bIsDebugging = true;
    dbgsetdebuggedbase(gFile.imageBase());
    strcpy_s(szDebuggeePath, fullUtf8.c_str());
    if(!ModLoad(gFile.imageBase(), gFile.imageSize(), fullUtf8.c_str(), false))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to load module from file."));
        DbgCloseStaticSession();
        return false;
    }
    DbSetPath(szUserDir, fullUtf8.c_str());
    DbCheckHash(ModContentHashFromAddr(gFile.imageBase()));
    MemUpdateMap();
    GuiDisasmAt(gFile.entry(), gFile.entry());
    gOpen = true;
    dprintf(QT_TRANSLATE_NOOP("DBG", "Static session \"%s\" mapped at %p.\n"), path, (void*)gFile.imageBase());
    return true;
}

void DbgCloseStaticSession()
{
    if(!gOpen && MemGetProvider() != &gFile)
        return;
    duint base = gFile.imageBase();
    gOpen = false;
    bIsDebugging = false;
    dbgsetdebuggedbase(0);
    szDebuggeePath[0] = '\0';
    if(MemGetProvider() == &gFile)
        MemSetProvider(nullptr);
    if(base)
        ModUnload(base);
    gFile.clear();
    EXCLUSIVE_ACQUIRE(LockMemoryPages);
    memoryPages.clear();
}
