#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>

#include "transport.h"

#include <atomic>
#include <mutex>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

namespace Transport
{
    namespace
    {
        std::string lastErrorText(const char* what, DWORD code)
        {
            char buffer[256] = "";
            FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, buffer, sizeof(buffer), nullptr);
            std::string text = buffer;
            while(!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' '))
                text.pop_back();
            return std::string(what) + " failed (" + std::to_string(code) + "): " + text;
        }

        // Standard handles: plain synchronous I/O. The host cancels a blocked
        // read with CancelSynchronousIo on the reading thread.
        class HandleConnection : public Connection
        {
        public:
            HandleConnection(HANDLE in, HANDLE out, const std::string & peer) : mIn(in), mOut(out), mPeer(peer) {}

            ~HandleConnection()
            {
                if(mOut != mIn && mOut != INVALID_HANDLE_VALUE)
                    CloseHandle(mOut);
                if(mIn != INVALID_HANDLE_VALUE)
                    CloseHandle(mIn);
            }

            bool read(char* buffer, size_t size, size_t & received) override
            {
                received = 0;
                if(mClosed)
                    return false;
                DWORD got = 0;
                DWORD want = size > 0x100000 ? 0x100000 : (DWORD)size;
                if(!ReadFile(mIn, buffer, want, &got, nullptr) || got == 0)
                    return false;
                received = got;
                return true;
            }

            bool write(const char* data, size_t size) override
            {
                while(size)
                {
                    if(mClosed)
                        return false;
                    DWORD written = 0;
                    DWORD chunk = size > 0x100000 ? 0x100000 : (DWORD)size;
                    if(!WriteFile(mOut, data, chunk, &written, nullptr) || written == 0)
                    {
                        close();
                        return false;
                    }
                    data += written;
                    size -= written;
                }
                return true;
            }

            void close() override
            {
                if(mClosed.exchange(true))
                    return;
                CancelIoEx(mIn, nullptr);
                if(mOut != mIn)
                    CancelIoEx(mOut, nullptr);
            }

            std::string peer() const override
            {
                return mPeer;
            }

        private:
            HANDLE mIn;
            HANDLE mOut;
            std::string mPeer;
            std::atomic<bool> mClosed{ false };
        };

        // Overlapped pipe I/O, so close() can wake a read or write from any
        // thread and a write can time out.
        class PipeConnection : public Connection
        {
        public:
            PipeConnection(HANDLE pipe, const std::string & peer) : mPipe(pipe), mPeer(peer)
            {
                mCloseEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                mReadEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                mWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            }

            ~PipeConnection()
            {
                close();
                CloseHandle(mPipe);
                CloseHandle(mCloseEvent);
                CloseHandle(mReadEvent);
                CloseHandle(mWriteEvent);
            }

            bool read(char* buffer, size_t size, size_t & received) override
            {
                received = 0;
                DWORD want = size > 0x100000 ? 0x100000 : (DWORD)size;
                DWORD got = 0;
                if(!transfer(false, buffer, want, got, mReadTimeoutMs ? mReadTimeoutMs : INFINITE) || got == 0)
                    return false;
                received = got;
                return true;
            }

            bool write(const char* data, size_t size) override
            {
                while(size)
                {
                    DWORD chunk = size > 0x100000 ? 0x100000 : (DWORD)size;
                    DWORD written = 0;
                    if(!transfer(true, const_cast<char*>(data), chunk, written, WriteTimeoutMs) || written == 0)
                    {
                        close();
                        return false;
                    }
                    data += written;
                    size -= written;
                }
                return true;
            }

            void close() override
            {
                if(mClosed.exchange(true))
                    return;
                SetEvent(mCloseEvent);
            }

            std::string peer() const override
            {
                return mPeer;
            }

        private:
            bool transfer(bool isWrite, char* buffer, DWORD size, DWORD & done, DWORD timeoutMs)
            {
                done = 0;
                if(mClosed)
                    return false;
                OVERLAPPED overlapped = {};
                overlapped.hEvent = isWrite ? mWriteEvent : mReadEvent;
                ResetEvent(overlapped.hEvent);
                BOOL ok = isWrite ? WriteFile(mPipe, buffer, size, nullptr, &overlapped) : ReadFile(mPipe, buffer, size, nullptr, &overlapped);
                if(!ok)
                {
                    DWORD error = GetLastError();
                    if(error == ERROR_MORE_DATA)
                        ok = TRUE; // message pipes only; this pipe is a byte stream
                    else if(error != ERROR_IO_PENDING)
                        return false;
                }
                HANDLE events[] = { overlapped.hEvent, mCloseEvent };
                DWORD wait = WaitForMultipleObjects(2, events, FALSE, timeoutMs);
                if(wait != WAIT_OBJECT_0)
                    CancelIoEx(mPipe, &overlapped);
                // Always collect the result, so the OVERLAPPED is no longer in use.
                if(!GetOverlappedResult(mPipe, &overlapped, &done, TRUE))
                    return false;
                return wait == WAIT_OBJECT_0;
            }

            HANDLE mPipe;
            std::string mPeer;
            HANDLE mCloseEvent;
            HANDLE mReadEvent;
            HANDLE mWriteEvent;
            std::atomic<bool> mClosed{ false };
        };

        class SocketConnection : public Connection
        {
        public:
            SocketConnection(SOCKET socket, const std::string & peer) : mSocket(socket), mPeer(peer)
            {
                SetHandleInformation((HANDLE)mSocket, HANDLE_FLAG_INHERIT, 0);
                BOOL noDelay = TRUE;
                setsockopt(mSocket, IPPROTO_TCP, TCP_NODELAY, (const char*)&noDelay, sizeof(noDelay));
                DWORD timeout = WriteTimeoutMs;
                setsockopt(mSocket, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));
            }

            ~SocketConnection()
            {
                close();
                closesocket(mSocket);
            }

            bool read(char* buffer, size_t size, size_t & received) override
            {
                received = 0;
                if(mClosed)
                    return false;
                if(mReadTimeoutMs)
                {
                    fd_set ready;
                    FD_ZERO(&ready);
                    FD_SET(mSocket, &ready);
                    timeval wait;
                    wait.tv_sec = (long)(mReadTimeoutMs / 1000);
                    wait.tv_usec = (long)((mReadTimeoutMs % 1000) * 1000);
                    int selected = select(0, &ready, nullptr, nullptr, &wait);
                    if(selected <= 0)
                        return false;
                }
                int want = size > 0x100000 ? 0x100000 : (int)size;
                int got = recv(mSocket, buffer, want, 0);
                if(got <= 0)
                    return false;
                received = (size_t)got;
                return true;
            }

            bool write(const char* data, size_t size) override
            {
                while(size)
                {
                    if(mClosed)
                        return false;
                    int chunk = size > 0x100000 ? 0x100000 : (int)size;
                    int sent = send(mSocket, data, chunk, 0);
                    if(sent <= 0)
                    {
                        close();
                        return false;
                    }
                    data += sent;
                    size -= (size_t)sent;
                }
                return true;
            }

            void close() override
            {
                if(mClosed.exchange(true))
                    return;
                // Wakes recv and send; the socket itself is closed by the
                // destructor, so its value is never reused while in use.
                shutdown(mSocket, SD_BOTH);
            }

            std::string peer() const override
            {
                return mPeer;
            }

        private:
            SOCKET mSocket;
            std::string mPeer;
            std::atomic<bool> mClosed{ false };
        };

        std::string socketPeer(const sockaddr_storage & address)
        {
            char host[INET6_ADDRSTRLEN] = "";
            unsigned port = 0;
            if(address.ss_family == AF_INET)
            {
                auto in = (const sockaddr_in*)&address;
                inet_ntop(AF_INET, (void*)&in->sin_addr, host, sizeof(host));
                port = ntohs(in->sin_port);
                return std::string("tcp:") + host + ":" + std::to_string(port);
            }
            auto in6 = (const sockaddr_in6*)&address;
            inet_ntop(AF_INET6, (void*)&in6->sin6_addr, host, sizeof(host));
            port = ntohs(in6->sin6_port);
            return std::string("tcp:[") + host + "]:" + std::to_string(port);
        }

        class TcpListener : public Listener
        {
        public:
            TcpListener(SOCKET socket, const std::string & text) : mSocket(socket), mText(text) {}

            ~TcpListener()
            {
                close();
            }

            std::shared_ptr<Connection> accept(std::string & error) override
            {
                while(true)
                {
                    SOCKET listener;
                    {
                        std::lock_guard<std::mutex> lock(mLock);
                        if(mSocket == INVALID_SOCKET)
                            return nullptr;
                        listener = mSocket;
                    }
                    sockaddr_storage address = {};
                    int length = sizeof(address);
                    SOCKET client = ::accept(listener, (sockaddr*)&address, &length);
                    if(client != INVALID_SOCKET)
                        return std::make_shared<SocketConnection>(client, socketPeer(address));
                    int code = WSAGetLastError();
                    {
                        std::lock_guard<std::mutex> lock(mLock);
                        if(mSocket == INVALID_SOCKET)
                            return nullptr;
                    }
                    if(code == WSAECONNRESET || code == WSAEINTR)
                        continue; // that client gave up; keep listening
                    error = lastErrorText("accept", code);
                    return nullptr;
                }
            }

            void close() override
            {
                std::lock_guard<std::mutex> lock(mLock);
                if(mSocket != INVALID_SOCKET)
                {
                    closesocket(mSocket);
                    mSocket = INVALID_SOCKET;
                }
            }

            std::string describe() const override
            {
                return mText;
            }

        private:
            std::mutex mLock;
            SOCKET mSocket;
            std::string mText;
        };

        // "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<this user>)"
        bool pipeSecurity(SECURITY_ATTRIBUTES & attributes, PSECURITY_DESCRIPTOR & descriptor, std::string & error)
        {
            HANDLE token = nullptr;
            if(!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
            {
                error = lastErrorText("OpenProcessToken", GetLastError());
                return false;
            }
            DWORD size = 0;
            GetTokenInformation(token, TokenUser, nullptr, 0, &size);
            std::string buffer(size ? size : 1, '\0');
            BOOL ok = GetTokenInformation(token, TokenUser, &buffer[0], size, &size);
            CloseHandle(token);
            if(!ok)
            {
                error = lastErrorText("GetTokenInformation", GetLastError());
                return false;
            }
            LPWSTR sid = nullptr;
            if(!ConvertSidToStringSidW(((TOKEN_USER*)&buffer[0])->User.Sid, &sid))
            {
                error = lastErrorText("ConvertSidToStringSid", GetLastError());
                return false;
            }
            std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;";
            sddl += sid;
            sddl += L")";
            LocalFree(sid);
            if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
            {
                error = lastErrorText("ConvertStringSecurityDescriptorToSecurityDescriptor", GetLastError());
                return false;
            }
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = descriptor;
            attributes.bInheritHandle = FALSE;
            return true;
        }

        class PipeListener : public Listener
        {
        public:
            PipeListener(const std::wstring & path, const std::string & text, PSECURITY_DESCRIPTOR descriptor)
                : mPath(path), mText(text), mDescriptor(descriptor)
            {
                mCloseEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
                mConnectEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            }

            ~PipeListener()
            {
                close();
                std::lock_guard<std::mutex> lock(mLock);
                if(mPending != INVALID_HANDLE_VALUE)
                    CloseHandle(mPending);
                CloseHandle(mCloseEvent);
                CloseHandle(mConnectEvent);
                if(mDescriptor)
                    LocalFree(mDescriptor);
            }

            // The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE,
            // so start-up fails if another process already owns the name.
            bool createInstance(bool first, std::string & error)
            {
                SECURITY_ATTRIBUTES attributes = {};
                attributes.nLength = sizeof(attributes);
                attributes.lpSecurityDescriptor = mDescriptor;
                attributes.bInheritHandle = FALSE;
                DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
                HANDLE pipe = CreateNamedPipeW(mPath.c_str(), openMode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                               PIPE_UNLIMITED_INSTANCES, 0x10000, 0x10000, 0, &attributes);
                if(pipe == INVALID_HANDLE_VALUE)
                {
                    DWORD code = GetLastError();
                    error = code == ERROR_ACCESS_DENIED && first ? "the pipe name is already in use: " + mText : lastErrorText("CreateNamedPipe", code);
                    return false;
                }
                mPending = pipe;
                return true;
            }

            std::shared_ptr<Connection> accept(std::string & error) override
            {
                std::lock_guard<std::mutex> lock(mLock);
                while(true)
                {
                    if(mClosed || mPending == INVALID_HANDLE_VALUE)
                        return nullptr;
                    OVERLAPPED overlapped = {};
                    overlapped.hEvent = mConnectEvent;
                    ResetEvent(mConnectEvent);
                    bool connected = false;
                    if(ConnectNamedPipe(mPending, &overlapped))
                        connected = true;
                    else
                    {
                        DWORD code = GetLastError();
                        if(code == ERROR_PIPE_CONNECTED)
                            connected = true;
                        else if(code != ERROR_IO_PENDING)
                        {
                            error = lastErrorText("ConnectNamedPipe", code);
                            return nullptr;
                        }
                    }
                    if(!connected)
                    {
                        HANDLE events[] = { mConnectEvent, mCloseEvent };
                        DWORD wait = WaitForMultipleObjects(2, events, FALSE, INFINITE);
                        if(wait != WAIT_OBJECT_0)
                            CancelIoEx(mPending, &overlapped);
                        DWORD ignored = 0;
                        connected = GetOverlappedResult(mPending, &overlapped, &ignored, TRUE) && wait == WAIT_OBJECT_0;
                        if(!connected)
                        {
                            if(mClosed)
                                return nullptr;
                            DisconnectNamedPipe(mPending); // a client that left at once
                            continue;
                        }
                    }
                    HANDLE pipe = mPending;
                    mPending = INVALID_HANDLE_VALUE;
                    ULONG clientPid = 0;
                    GetNamedPipeClientProcessId(pipe, &clientPid);
                    // Keep an instance waiting before handing this one out, so
                    // the name is never free for another process to take.
                    std::string nextError;
                    if(!createInstance(false, nextError))
                        error = nextError; // reported; this client is still served
                    return std::make_shared<PipeConnection>(pipe, mText + " (pid " + std::to_string(clientPid) + ")");
                }
            }

            void close() override
            {
                if(mClosed.exchange(true))
                    return;
                SetEvent(mCloseEvent);
            }

            std::string describe() const override
            {
                return mText;
            }

        private:
            std::mutex mLock; // one accept at a time
            std::wstring mPath;
            std::string mText;
            PSECURITY_DESCRIPTOR mDescriptor;
            HANDLE mPending = INVALID_HANDLE_VALUE;
            HANDLE mCloseEvent;
            HANDLE mConnectEvent;
            std::atomic<bool> mClosed{ false };
        };

        std::unique_ptr<Listener> listenTcp(const Serve::Endpoint & endpoint, std::string & error)
        {
            sockaddr_storage address = {};
            int length = 0;
            int family = endpoint.host.find(':') == std::string::npos ? AF_INET : AF_INET6;
            if(family == AF_INET)
            {
                auto in = (sockaddr_in*)&address;
                in->sin_family = AF_INET;
                in->sin_port = htons(endpoint.port);
                if(inet_pton(AF_INET, endpoint.host.c_str(), &in->sin_addr) != 1)
                {
                    error = "not an IPv4 address: " + endpoint.host;
                    return nullptr;
                }
                length = sizeof(sockaddr_in);
            }
            else
            {
                auto in6 = (sockaddr_in6*)&address;
                in6->sin6_family = AF_INET6;
                in6->sin6_port = htons(endpoint.port);
                if(inet_pton(AF_INET6, endpoint.host.c_str(), &in6->sin6_addr) != 1)
                {
                    error = "not an IPv6 address: " + endpoint.host;
                    return nullptr;
                }
                length = sizeof(sockaddr_in6);
            }
            SOCKET s = WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            if(s == INVALID_SOCKET)
            {
                error = lastErrorText("WSASocket", WSAGetLastError());
                return nullptr;
            }
            SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
            BOOL exclusive = TRUE;
            setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
            if(bind(s, (sockaddr*)&address, length) != 0 || listen(s, 4) != 0)
            {
                error = lastErrorText(("listening on " + endpoint.text).c_str(), WSAGetLastError());
                closesocket(s);
                return nullptr;
            }
            return std::unique_ptr<Listener>(new TcpListener(s, endpoint.text));
        }

        std::unique_ptr<Listener> listenPipe(const Serve::Endpoint & endpoint, std::string & error)
        {
            SECURITY_ATTRIBUTES attributes = {};
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            if(!pipeSecurity(attributes, descriptor, error))
                return nullptr;
            std::wstring path = L"\\\\.\\pipe\\";
            for(char ch : endpoint.pipeName)
                path.push_back((wchar_t)(unsigned char)ch); // ASCII only (checked by ParseEndpoint)
            std::unique_ptr<PipeListener> listener(new PipeListener(path, endpoint.text, descriptor));
            if(!listener->createInstance(true, error))
                return nullptr;
            return std::unique_ptr<Listener>(listener.release());
        }
    }

    std::shared_ptr<Connection> FromHandles(void* in, void* out, const std::string & peer)
    {
        return std::make_shared<HandleConnection>((HANDLE)in, (HANDLE)out, peer);
    }

    std::unique_ptr<Listener> Listen(const Serve::Endpoint & endpoint, std::string & error)
    {
        if(endpoint.kind == Serve::Endpoint::Pipe)
            return listenPipe(endpoint, error);
        return listenTcp(endpoint, error);
    }

    bool StartSockets(std::string & error)
    {
        WSADATA data = {};
        int code = WSAStartup(MAKEWORD(2, 2), &data);
        if(code != 0)
        {
            error = lastErrorText("WSAStartup", (DWORD)code);
            return false;
        }
        return true;
    }
}
