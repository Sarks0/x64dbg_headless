#include <windows.h>

#include "serverun.h"

#include "json.h"
#include "stringutils.h"

#include <ctime>
#include <vector>

namespace ServeRun
{
    namespace
    {
        // Extra time past the run's own timeout and watchdog before the server
        // kills the child itself.
        const unsigned long CapGraceSeconds = 300;
        const unsigned long long DefaultTimeoutSeconds = 60;
        const unsigned long long DefaultWatchdogSeconds = 300;
        const size_t MaxReportBytes = 32 * 1024 * 1024;
        const size_t MaxFiles = 10000;
        const size_t ConsoleTailBytes = 4096;

        bool readFile(const std::wstring & path, size_t limit, std::string & out, bool tail)
        {
            out.clear();
            HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
            if(file == INVALID_HANDLE_VALUE)
                return false;
            LARGE_INTEGER size = {};
            bool ok = GetFileSizeEx(file, &size) != FALSE;
            if(ok && (unsigned long long)size.QuadPart > limit)
            {
                if(!tail)
                    ok = false;
                else
                {
                    LARGE_INTEGER offset;
                    offset.QuadPart = size.QuadPart - (LONGLONG)limit;
                    ok = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
                    size.QuadPart = (LONGLONG)limit;
                }
            }
            if(ok && size.QuadPart)
            {
                out.resize((size_t)size.QuadPart);
                DWORD read = 0;
                ok = ReadFile(file, &out[0], (DWORD)out.size(), &read, nullptr) != FALSE;
                out.resize(read);
            }
            CloseHandle(file);
            return ok;
        }

        void listFiles(const std::wstring & root, const std::wstring & relative, Json::ArrayWriter & files, size_t & count)
        {
            WIN32_FIND_DATAW data;
            std::wstring pattern = root + (relative.empty() ? L"" : L"\\" + relative) + L"\\*";
            HANDLE find = FindFirstFileW(pattern.c_str(), &data);
            if(find == INVALID_HANDLE_VALUE)
                return;
            do
            {
                std::wstring name = data.cFileName;
                if(name == L"." || name == L"..")
                    continue;
                std::wstring child = relative.empty() ? name : relative + L"\\" + name;
                if(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                    continue; // never follow links out of the run directory
                if(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                {
                    listFiles(root, child, files, count);
                    continue;
                }
                if(count++ >= MaxFiles)
                    break;
                std::string path = Utf16ToUtf8(child);
                for(auto & ch : path)
                {
                    if(ch == '\\')
                        ch = '/';
                }
                unsigned long long size = ((unsigned long long)data.nFileSizeHigh << 32) | data.nFileSizeLow;
                files.raw(Json::ObjectWriter().str("path", path).num("size", (int64_t)size).done());
            }
            while(FindNextFileW(find, &data));
            FindClose(find);
        }

        std::string makeRunId(unsigned counter)
        {
            time_t now = time(nullptr);
            struct tm local = {};
            localtime_s(&local, &now);
            char buffer[64];
            strftime(buffer, sizeof(buffer), "%Y%m%d-%H%M%S", &local);
            return std::string(buffer) + "-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(counter);
        }

        std::wstring exePath()
        {
            std::vector<wchar_t> buffer(MAX_PATH);
            while(true)
            {
                DWORD length = GetModuleFileNameW(nullptr, buffer.data(), (DWORD)buffer.size());
                if(length == 0)
                    return std::wstring();
                if(length < buffer.size())
                    return std::wstring(buffer.data(), length);
                buffer.resize(buffer.size() * 2);
            }
        }
    }

    Manager::~Manager()
    {
        shutdown();
    }

    bool Manager::start(const Serve::RunRequest & request, const std::wstring & samplePath, const std::wstring & workDir,
                        const std::function<void(const Result &)> & onFinished, std::string & runId, unsigned long & pid,
                        std::string & errorCode, std::string & error)
    {
        std::lock_guard<std::mutex> lock(mLock);
        if(mShutdown)
        {
            errorCode = "run_failed";
            error = "the server is shutting down";
            return false;
        }
        if(mBusy)
        {
            errorCode = "busy";
            error = "a run is already active; wait for it or send run_cancel";
            return false;
        }
        if(mThread.joinable())
            mThread.join(); // the previous worker is finishing its callback

        runId = makeRunId(++mCounter);
        std::wstring runsDir = workDir + L"\\runs";
        std::wstring runDir = runsDir + L"\\" + Utf8ToUtf16(runId);
        CreateDirectoryW(runsDir.c_str(), nullptr);
        if(!CreateDirectoryW(runDir.c_str(), nullptr))
        {
            errorCode = "io_error";
            error = "could not create the run directory runs/" + runId;
            return false;
        }

        std::vector<std::string> args;
        args.push_back(Utf16ToUtf8(exePath()));
        args.push_back("run");
        auto runArgs = Serve::BuildRunArguments(request, Utf16ToUtf8(samplePath), Utf16ToUtf8(runDir));
        args.insert(args.end(), runArgs.begin(), runArgs.end());
        std::wstring commandLine = Utf8ToUtf16(Serve::JoinCommandLine(args));

        // The child's output goes to console.log; nothing else is inherited.
        SECURITY_ATTRIBUTES inherit = { sizeof(inherit), nullptr, TRUE };
        HANDLE output = CreateFileW((runDir + L"\\console.log").c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, &inherit, CREATE_ALWAYS, 0, nullptr);
        HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit, OPEN_EXISTING, 0, nullptr);
        if(output == INVALID_HANDLE_VALUE || input == INVALID_HANDLE_VALUE)
        {
            if(output != INVALID_HANDLE_VALUE)
                CloseHandle(output);
            if(input != INVALID_HANDLE_VALUE)
                CloseHandle(input);
            errorCode = "io_error";
            error = "could not open console.log for the run";
            return false;
        }

        SIZE_T attributeSize = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attributeSize);
        std::vector<char> attributeBuffer(attributeSize);
        auto attributes = (LPPROC_THREAD_ATTRIBUTE_LIST)attributeBuffer.data();
        HANDLE inherited[] = { output, input };
        bool attributesOk = InitializeProcThreadAttributeList(attributes, 1, 0, &attributeSize) &&
                            UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr);

        HANDLE job = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        bool jobOk = job && SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));

        STARTUPINFOEXW startup = {};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = input;
        startup.StartupInfo.hStdOutput = output;
        startup.StartupInfo.hStdError = output;
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION process = {};
        BOOL created = FALSE;
        if(attributesOk && jobOk)
        {
            std::vector<wchar_t> mutableLine(commandLine.begin(), commandLine.end());
            mutableLine.push_back(L'\0');
            created = CreateProcessW(nullptr, mutableLine.data(), nullptr, nullptr, TRUE,
                                     CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                     runDir.c_str(), &startup.StartupInfo, &process);
        }
        DWORD createError = GetLastError();
        if(attributesOk)
            DeleteProcThreadAttributeList(attributes);
        CloseHandle(output);
        CloseHandle(input);
        if(!created)
        {
            if(job)
                CloseHandle(job);
            errorCode = "run_failed";
            error = !jobOk ? "could not create a job object for the run" : "could not start the run (error " + std::to_string(createError) + ")";
            return false;
        }
        if(!AssignProcessToJobObject(job, process.hProcess))
        {
            // Without the job, cancel and shutdown could not reach the sample.
            TerminateProcess(process.hProcess, 1);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            CloseHandle(job);
            errorCode = "run_failed";
            error = "could not put the run in a job object (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        ResumeThread(process.hThread);
        CloseHandle(process.hThread);
        pid = process.dwProcessId;

        unsigned long long seconds = (request.timeoutSeconds ? request.timeoutSeconds : DefaultTimeoutSeconds) +
                                     (request.watchdogSeconds ? request.watchdogSeconds : DefaultWatchdogSeconds) + CapGraceSeconds;
        unsigned long capMs = seconds >= 4000000ull ? 0xFFFFFFF0ul : (unsigned long)(seconds * 1000);

        Result result;
        result.runId = runId;
        result.runDir = "runs/" + runId;
        mJob = job;
        mBusy = true;
        mCancelled = false;
        mThread = std::thread(&Manager::worker, this, (void*)process.hProcess, (void*)job, capMs, result, runDir, onFinished);
        return true;
    }

    void Manager::worker(void* processHandle, void* jobHandle, unsigned long capMs, Result result, std::wstring runDir, std::function<void(const Result &)> onFinished)
    {
        HANDLE process = (HANDLE)processHandle;
        HANDLE job = (HANDLE)jobHandle;
        if(WaitForSingleObject(process, capMs) == WAIT_TIMEOUT)
        {
            result.serverTimeout = true;
            TerminateJobObject(job, 1);
            WaitForSingleObject(process, 30000);
        }
        DWORD code = 0;
        GetExitCodeProcess(process, &code);
        CloseHandle(process);
        {
            std::lock_guard<std::mutex> lock(mLock);
            // Anything the sample left running dies with the job.
            TerminateJobObject(job, 1);
            CloseHandle(job);
            mJob = nullptr;
            result.cancelled = mCancelled;
        }
        result.exitCode = code;

        std::string text;
        if(readFile(runDir + L"\\report.json", MaxReportBytes, text, false))
        {
            Json::Value value;
            std::string error;
            // Re-encoded: one line, whatever the report's own formatting.
            if(Json::Parse(text, value, error))
                result.reportJson = Json::Encode(value);
        }
        Json::ArrayWriter files;
        size_t count = 0;
        listFiles(runDir, std::wstring(), files, count);
        result.filesJson = files.done();
        readFile(runDir + L"\\console.log", ConsoleTailBytes, result.consoleTail, true);

        {
            std::lock_guard<std::mutex> lock(mLock);
            mBusy = false;
        }
        if(onFinished)
            onFinished(result);
    }

    bool Manager::cancel()
    {
        std::lock_guard<std::mutex> lock(mLock);
        if(!mBusy || !mJob)
            return false;
        mCancelled = true;
        TerminateJobObject((HANDLE)mJob, 1);
        return true;
    }

    void Manager::shutdown()
    {
        {
            std::lock_guard<std::mutex> lock(mLock);
            mShutdown = true;
            if(mJob)
            {
                mCancelled = true;
                TerminateJobObject((HANDLE)mJob, 1);
            }
        }
        if(mThread.joinable() && mThread.get_id() != std::this_thread::get_id())
            mThread.join();
    }
}
