#pragma once

// Byte streams for the JSON-lines protocol: standard handles (-json), TCP and
// named pipes ("serve"). Windows only.

#include "servecore.h"

#include <memory>
#include <mutex>
#include <string>

namespace Transport
{
    class Connection
    {
    public:
        virtual ~Connection() {}
        // False at end of input, on error, or once close() was called.
        virtual bool read(char* buffer, size_t size, size_t & received) = 0;
        // False when the data could not all be written (including a peer that
        // has not read for WriteTimeoutMs); the connection is closed then.
        virtual bool write(const char* data, size_t size) = 0;
        // Serialize concurrent writers (events and responses) per connection.
        bool writeAtomic(const char* data, size_t size)
        {
            std::lock_guard<std::mutex> lock(mWriteMutex);
            if(mWritesClosed)
                return false;
            return write(data, size);
        }
        // Write one final line and reject every later writer on this connection.
        bool writeAtomicFinal(const char* data, size_t size)
        {
            std::lock_guard<std::mutex> lock(mWriteMutex);
            if(mWritesClosed)
                return false;
            bool ok = write(data, size);
            mWritesClosed = true;
            return ok;
        }
        // Wakes a blocked read or write. Safe from any thread, more than once.
        virtual void close() = 0;
        virtual std::string peer() const = 0;
        // 0 waits indefinitely. A positive value makes read() return false when
        // nothing arrives in time, so an unauthenticated client cannot sit forever.
        void setReadTimeoutMs(unsigned ms)
        {
            mReadTimeoutMs = ms;
        }

    protected:
        unsigned mReadTimeoutMs = 0;
        std::mutex mWriteMutex;
        bool mWritesClosed = false; // guarded by mWriteMutex
    };

    // A client that does not read for this long is dropped, so a stuck client
    // cannot stall the debug loop that emits events.
    const unsigned WriteTimeoutMs = 30000;

    // Takes ownership of both handles (they may be the same handle).
    std::shared_ptr<Connection> FromHandles(void* in, void* out, const std::string & peer);

    class Listener
    {
    public:
        virtual ~Listener() {}
        // Null once close() was called, or on a failure that ends listening.
        virtual std::shared_ptr<Connection> accept(std::string & error) = 0;
        virtual void close() = 0;
        virtual std::string describe() const = 0;
    };

    // Binds now, so a busy port or a squatted pipe name fails at start-up.
    // TCP: exclusive address use, not inherited by child processes.
    // Pipes: local clients only, access for this user, SYSTEM and Administrators.
    std::unique_ptr<Listener> Listen(const Serve::Endpoint & endpoint, std::string & error);

    bool StartSockets(std::string & error);
}
