#include "sha256.h"

#include "stringutils.h"

#include <bcrypt.h>

#include <vector>

bool Sha256OfFile(const char* path, char out[65])
{
    if(out)
        out[0] = '\0';
    if(!path || !*path || !out)
        return false;

    HANDLE hFile = CreateFileW(StringUtils::Utf8ToUtf16(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if(hFile == INVALID_HANDLE_VALUE)
        return false;

    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
    {
        DWORD objectLength = 0;
        DWORD ignored = 0;
        std::vector<UCHAR> object;
        if(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objectLength, sizeof(objectLength), &ignored, 0) == 0)
            object.resize(objectLength);
        if(!object.empty() && BCryptCreateHash(algorithm, &hash, object.data(), objectLength, nullptr, 0, 0) == 0)
        {
            uint8_t buffer[1 << 16];
            ok = true;
            while(ok)
            {
                DWORD read = 0;
                if(!ReadFile(hFile, buffer, sizeof(buffer), &read, nullptr))
                {
                    ok = false;
                    break;
                }
                if(read == 0)
                    break;
                if(BCryptHashData(hash, buffer, read, 0) != 0)
                    ok = false;
            }
            uint8_t digest[32] = {};
            if(ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0)
            {
                for(size_t i = 0; i < sizeof(digest); i++)
                    sprintf_s(out + i * 2, 3, "%02x", digest[i]);
            }
            else
                ok = false;
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    CloseHandle(hFile);
    return ok;
}
