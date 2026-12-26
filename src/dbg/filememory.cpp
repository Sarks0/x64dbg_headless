#include "filememory.h"

#include "analysis/controlflowanalysis.h"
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
        bool header = false;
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
        const bool read = (characteristics & IMAGE_SCN_MEM_READ) != 0;
        const bool write = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        const bool execute = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if(execute && write)
            return PAGE_EXECUTE_READWRITE;
        if(execute && read)
            return PAGE_EXECUTE_READ;
        if(execute)
            return PAGE_EXECUTE;
        if(write)
            return PAGE_READWRITE;
        if(read)
            return PAGE_READONLY;
        return PAGE_NOACCESS;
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
        PIMAGE_NT_HEADERS nt = nullptr;
        if(!NT_SUCCESS(ModImageNtHeaders((duint)mImage.data(), mImage.size(), &nt)))
        {
            error = "Mapped image headers are not valid for relocation.";
            return false;
        }
        const auto optionalSize = nt->FileHeader.SizeOfOptionalHeader;
        const uint64_t directoryEnd = nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
                                      ? FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, DataDirectory) + (uint64_t)(IMAGE_DIRECTORY_ENTRY_BASERELOC + 1) * sizeof(IMAGE_DATA_DIRECTORY)
                                      : FIELD_OFFSET(IMAGE_OPTIONAL_HEADER32, DataDirectory) + (uint64_t)(IMAGE_DIRECTORY_ENTRY_BASERELOC + 1) * sizeof(IMAGE_DATA_DIRECTORY);
        if(optionalSize < directoryEnd || nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC)
        {
            error = "Image has no base relocation directory and cannot be mapped at another base.";
            return false;
        }
        auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if(dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_BASE_RELOCATION))
        {
            error = "Image has no usable base relocations and cannot be mapped at another base.";
            return false;
        }
        uint64_t cursor = dir.VirtualAddress;
        uint64_t end = cursor + dir.Size;
        if(end < cursor || end > mImage.size())
        {
            error = "Relocation directory is outside the image.";
            return false;
        }
        while(cursor + sizeof(IMAGE_BASE_RELOCATION) <= end)
        {
            auto block = (PIMAGE_BASE_RELOCATION)(mImage.data() + cursor);
            if(block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
            {
                error = "Malformed base relocation block.";
                return false;
            }
            uint64_t blockEnd = cursor + block->SizeOfBlock;
            if(blockEnd < cursor || blockEnd > end)
            {
                error = "Base relocation block is outside the relocation directory.";
                return false;
            }
            auto count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto entries = (WORD*)(block + 1);
            for(size_t i = 0; i < count; i++)
            {
                WORD type = entries[i] >> 12;
                WORD offset = entries[i] & 0xFFF;
                uint64_t rva = (uint64_t)block->VirtualAddress + offset;
                if(type == IMAGE_REL_BASED_ABSOLUTE)
                    continue;
                if(type == IMAGE_REL_BASED_HIGHLOW)
                {
                    if(rva + sizeof(DWORD) > mImage.size())
                        continue;
                    DWORD value = 0;
                    memcpy(&value, mImage.data() + rva, sizeof(value));
                    value += (DWORD)delta;
                    memcpy(mImage.data() + rva, &value, sizeof(value));
                }
                else if(type == IMAGE_REL_BASED_DIR64)
                {
                    if(rva + sizeof(uint64_t) > mImage.size())
                        continue;
                    uint64_t value = 0;
                    memcpy(&value, mImage.data() + rva, sizeof(value));
                    value += (uint64_t)delta;
                    memcpy(mImage.data() + rva, &value, sizeof(value));
                }
                else
                {
                    error = "Unsupported relocation type.";
                    return false;
                }
            }
            cursor = blockEnd;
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
        // Same bounds as the debugger's module loader, including SizeOfOptionalHeader.
        // IMAGE_FIRST_SECTION follows that field, not sizeof(IMAGE_NT_HEADERS).
        PIMAGE_NT_HEADERS nt = nullptr;
        if(!NT_SUCCESS(ModImageNtHeaders((duint)file.data(), file.size(), &nt)))
        {
            error = "Invalid PE header.";
            return false;
        }
#ifdef _WIN64
        if(nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
#else
        if(nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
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
        // read/query compare against mBase + SizeOfImage; that end must not wrap.
        if(mBase + sizeOfImage < mBase)
        {
            error = "The image does not fit at that base.";
            mBase = 0;
            return false;
        }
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
            header.header = true;
            mSections.push_back(header);
        }

        auto section = IMAGE_FIRST_SECTION(nt);
        for(WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, section++)
        {
            uint64_t virtualAddress = section->VirtualAddress;
            uint64_t virtualSize = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
            if(virtualSize == 0 || virtualAddress >= sizeOfImage)
                continue;
            if(virtualAddress + virtualSize > sizeOfImage)
                virtualSize = sizeOfImage - virtualAddress;
            uint64_t rawOffset = section->PointerToRawData;
            uint64_t rawSize = section->SizeOfRawData;
            if(rawSize == 0 || rawOffset >= file.size())
                rawSize = 0;
            else if(rawOffset + rawSize > file.size())
                rawSize = file.size() - rawOffset;
            uint64_t copySize = std::min(rawSize, virtualSize);
            if(copySize)
                memcpy(mImage.data() + virtualAddress, file.data() + rawOffset, (size_t)copySize);

            MappedSection mapped;
            mapped.addr = mBase + section->VirtualAddress;
            mapped.size = virtualSize;
            mapped.protect = sectionProtect(section->Characteristics);
            mSections.push_back(mapped);
        }

        // Match the loader's page map. VirtualSize stops early; the committed
        // page continues to the next section, and cfanal's range is that page.
        // Bytes past VirtualSize stay zero. The copied raw bytes do not grow.
        for(auto & mapped : mSections)
        {
            if(mapped.header || mapped.addr < mBase)
                continue;
            uint64_t start = mapped.addr - mBase;
            uint64_t padded = (mapped.size + 0x1000 - 1) & ~(uint64_t)0xFFF;
            uint64_t limit = sizeOfImage;
            for(const auto & other : mSections)
            {
                if(other.header || other.addr <= mapped.addr)
                    continue;
                uint64_t otherStart = other.addr - mBase;
                if(otherStart < limit)
                    limit = otherStart;
            }
            if(start >= limit)
                continue;
            if(padded > limit - start)
                padded = limit - start;
            mapped.size = (duint)padded;
        }

        int64_t delta = (int64_t)mBase - (int64_t)preferred;
        if(!applyRelocations(delta, error))
        {
            clear();
            return false;
        }
        // The copied header still says the preferred base. Rewrite it only after the
        // mapped image passes the same header bounds check as the file.
        if(delta != 0)
        {
            PIMAGE_NT_HEADERS mappedNt = nullptr;
            if(!NT_SUCCESS(ModImageNtHeaders((duint)mImage.data(), mImage.size(), &mappedNt)))
            {
                error = "Mapped image headers are not valid for relocation.";
                clear();
                return false;
            }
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

        const MappedSection* hit = nullptr;
        const MappedSection* next = nullptr;
        for(const auto & section : mSections)
        {
            if(addr >= section.addr && addr < section.addr + section.size)
            {
                // The copied headers overlap a real section when that section
                // starts inside SizeOfHeaders. The section protection wins.
                if(!section.header)
                {
                    hit = &section;
                    break;
                }
                if(!hit)
                    hit = &section;
                continue;
            }
            if(section.addr > addr && (next == nullptr || section.addr < next->addr))
                next = &section;
        }
        if(hit)
        {
            duint regionEnd = hit->addr + hit->size;
            if(hit->header)
            {
                for(const auto & section : mSections)
                {
                    if(!section.header && section.addr > hit->addr && section.addr < regionEnd)
                        regionEnd = section.addr;
                }
            }
            info->BaseAddress = (PVOID)hit->addr;
            info->AllocationBase = (PVOID)mBase;
            info->RegionSize = regionEnd - hit->addr;
            info->State = MEM_COMMIT;
            info->Protect = hit->protect;
            info->AllocationProtect = hit->protect;
            info->Type = MEM_IMAGE;
            return true;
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
    // fullLen includes the null terminator when the buffer is too small, and the buffer is then undefined.
    String fullUtf8 = (fullLen > 0 && fullLen < _countof(fullPath)) ? StringUtils::Utf16ToUtf8(fullPath) : String(path);
    if(fullUtf8.empty() || fullUtf8.size() >= _countof(szDebuggeePath))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "The file path is too long."));
        gFile.clear();
        return false;
    }

    MemSetProvider(&gFile);
    bIsDebugging = true;
    lock(WAITID_RUN);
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
    unlock(WAITID_RUN);
    dbgsetdebuggedbase(0);
    szDebuggeePath[0] = '\0';
    if(MemGetProvider() == &gFile)
        MemSetProvider(nullptr);
    DbClear(false);
    CfSetBlockCache({});
    if(base)
        ModUnload(base);
    gFile.clear();
    EXCLUSIVE_ACQUIRE(LockMemoryPages);
    memoryPages.clear();
}
