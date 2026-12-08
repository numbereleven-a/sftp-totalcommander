#include "global.h"
#include "PhpAgentClient.h"
#include "RequestDigest.h"
#include "PhpRequestSigning.h"
#include "res/resource.h"
#include <winhttp.h>
#include <array>
#include <string>
#include <vector>
#include <memory>
#include <algorithm>
#include <format>
#include <cctype>
#include <cstdlib>
#include <regex>
#include <mutex>
#include <unordered_map>
#include <bcrypt.h>
#include <ctime>
#include "CoreUtils.h"
#include "UtfConversion.h"
#include "UnicodeHelpers.h"
#include "SftpInternal.h"
#include "PluginEntryPoints.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")

#define PHP_LOG(fmt, ...) SFTP_LOG("PHP", fmt, ##__VA_ARGS__)

// Load a translated string as UTF-8 (LNG takes priority, then RC).
static std::string PhpLngStr(UINT id, const char* fallback)
{
    const char* s = LngGetString(id);
    if (s) return s;
    std::array<char, 512> buf{};
    const int n = LoadStringA(hinst, id, buf.data(), static_cast<int>(buf.size()) - 1);
    return n > 0 ? std::string(buf.data(), static_cast<size_t>(n)) : (fallback ? fallback : "");
}

// Replace first occurrence of "{}" in templ with each arg in order.
static std::string PhpFmtStr(UINT id, const char* fallback, std::initializer_list<std::string> args)
{
    std::string s = PhpLngStr(id, fallback);
    for (const auto& a : args) {
        const auto p = s.find("{}");
        if (p == std::string::npos) break;
        s = s.substr(0, p) + a + s.substr(p + 2);
    }
    return s;
}

namespace {

struct AgentUrl {
    bool secure = false;
    INTERNET_PORT port = 0;
    std::wstring host;
    std::wstring object;
};

struct HttpHandles {
    HINTERNET session = nullptr;
    HINTERNET connect = nullptr;
    HINTERNET request = nullptr;
    ~HttpHandles() {
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        if (session) WinHttpCloseHandle(session);
    }
};

static bool ParseAgentUrl(pConnectSettings cs, AgentUrl* out);
static bool QueryStatus(HINTERNET request, DWORD* outStatus);
static bool QueryHeaderInt64(HINTERNET request, const wchar_t* headerName, int64_t* outValue);
static int ReadAllResponse(HINTERNET request, std::string& outBody);

struct AutoFileHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit AutoFileHandle(HANDLE in = INVALID_HANDLE_VALUE) : h(in) {}
    ~AutoFileHandle() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
    HANDLE get() const noexcept { return h; }
};

// Utf8ToWide removed - use unicode_util::utf8_to_wstring() instead
// WideToUtf8 removed - use unicode_util::wide_to_narrow() instead

static bool StartsWithIcase(const std::string& s, const std::string& prefix)
{
    if (prefix.size() > s.size())
        return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(s[i]);
        const unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (std::tolower(a) != std::tolower(b))
            return false;
    }
    return true;
}

static std::string NormalizePhpRemotePath(pConnectSettings cs, LPCWSTR pathW)
{
    std::string p = unicode_util::wide_to_narrow(pathW ? pathW : L".");
    if (p.empty())
        return ".";
    ReplaceBackslashBySlash(p.data());

    // Collapse duplicate slashes.
    std::string collapsed;
    collapsed.reserve(p.size());
    bool lastSlash = false;
    for (char c : p) {
        if (c == '/') {
            if (!lastSlash)
                collapsed.push_back(c);
            lastSlash = true;
        } else {
            collapsed.push_back(c);
            lastSlash = false;
        }
    }
    p.swap(collapsed);
    while (!p.empty() && p.front() == '/')
        p.erase(p.begin());


    while (!p.empty() && (p.front() == '/' || p.front() == '\\'))
        p.erase(p.begin());
    return p.empty() ? "." : p;
}

static std::wstring UrlEncodeUtf8(const std::string& v)
{
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(v.size() * 3);
    for (unsigned char c : v) {
        const bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' || c == '/';
        if (safe) {
            out.push_back((char)c);
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0xF]);
            out.push_back(hex[c & 0xF]);
        }
    }
    return unicode_util::utf8_to_wstring(out);
}

static int ProbeAgent(pConnectSettings cs, std::string* outBody, std::string* outError, DWORD* outStatus = nullptr);

static std::wstring PhpAgentAuthHeaders(pConnectSettings cs, const wchar_t* method,
    const wchar_t* operation, const char*, const std::wstring& target, const std::string& bodyHash)
{
    if (!cs) return {};
    if (!cs->php_auth_known && ProbeAgent(cs, nullptr, nullptr) != SFTP_OK)
        return {};
    const std::string headers = SignPhpRequest(cs->password, cs->php_auth_salt,
        unicode_util::wide_to_narrow(method), unicode_util::wide_to_narrow(operation),
        unicode_util::wide_to_narrow(target.c_str()), bodyHash, cs->php_clock_offset);
    return unicode_util::utf8_to_wstring(headers);
}

static bool ParseAgentUrl(pConnectSettings cs, AgentUrl* out)
{
    if (!cs || !out || cs->server.empty())
        return false;
    std::wstring url = unicode_util::utf8_to_wstring(cs->server);
    if (url.empty())
        return false;

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    std::array<wchar_t, 512> host{};
    std::array<wchar_t, 2048> path{};
    std::array<wchar_t, 2048> extra{};
    uc.lpszHostName = host.data();
    uc.dwHostNameLength = (DWORD)host.size();
    uc.lpszUrlPath = path.data();
    uc.dwUrlPathLength = (DWORD)path.size();
    uc.lpszExtraInfo = extra.data();
    uc.dwExtraInfoLength = (DWORD)extra.size();
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc))
        return false;

    out->secure = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    out->port = uc.nPort;
    out->host.assign(host.data(), uc.dwHostNameLength);
    out->object.assign(path.data(), uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0)
        out->object.append(extra.data(), uc.dwExtraInfoLength);
    if (out->object.empty())
        out->object = L"/";
    return true;
}

static std::wstring BuildObjectPath(const std::wstring& baseObject, const std::wstring& query)
{
    if (query.empty())
        return baseObject;
    std::wstring out = baseObject;
    out += (baseObject.find(L'?') == std::wstring::npos) ? L'?' : L'&';
    out += query;
    return out;
}

static std::string Base64DecodeString(const std::string& b64)
{
    if (b64.empty())
        return {};
    std::vector<char> out((b64.size() * 3) / 4 + 8);
    int n = MimeDecode(b64.c_str(), b64.size(), out.data(), out.size());
    if (n <= 0)
        return {};
    return std::string(out.data(), (size_t)n);
}

static bool ExtractJsonStringField(const std::string& body, const char* field, std::string* out)
{
    if (!field || !out)
        return false;
    std::string pattern = "\"";
    pattern += field;
    pattern += "\"\\s*:\\s*\"([^\"]*)\"";
    std::smatch m;
    if (!std::regex_search(body, m, std::regex(pattern)) || m.size() < 2)
        return false;
    *out = m[1].str();
    return true;
}

static bool ExtractJsonIntField(const std::string& body, const char* field, int* out)
{
    if (!field || !out)
        return false;
    std::string pattern = "\"";
    pattern += field;
    pattern += "\"\\s*:\\s*(-?[0-9]+)";
    std::smatch m;
    if (!std::regex_search(body, m, std::regex(pattern)) || m.size() < 2)
        return false;
    *out = atoi(m[1].str().c_str());
    return true;
}

static bool ExtractJsonInt64Field(const std::string& body, const char* field, int64_t* out)
{
    if (!field || !out)
        return false;
    std::string pattern = "\"";
    pattern += field;
    pattern += "\"\\s*:\\s*(-?[0-9]+)";
    std::smatch m;
    if (!std::regex_search(body, m, std::regex(pattern)) || m.size() < 2)
        return false;
    *out = std::strtoll(m[1].str().c_str(), nullptr, 10);
    return true;
}

static bool ExtractJsonBoolField(const std::string& body, const char* field, bool* out)
{
    if (!field || !out)
        return false;
    std::string pattern = "\"";
    pattern += field;
    pattern += "\"\\s*:\\s*(true|false|1|0)";
    std::smatch m;
    if (!std::regex_search(body, m, std::regex(pattern, std::regex::icase)) || m.size() < 2)
        return false;
    std::string v = m[1].str();
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    *out = (v == "true" || v == "1");
    return true;
}

static bool ExtractErrorMessage(const std::string& body, std::string* out)
{
    if (!out)
        return false;
    std::string msg;
    if (ExtractJsonStringField(body, "message", &msg)) {
        *out = msg;
        return true;
    }
    return false;
}

static bool QueryStatus(HINTERNET request, DWORD* outStatus)
{
    DWORD code = 0;
    DWORD sz = sizeof(code);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &sz, WINHTTP_NO_HEADER_INDEX))
        return false;
    *outStatus = code;
    return true;
}

static bool QueryHeaderInt64(HINTERNET request, const wchar_t* headerName, int64_t* outValue)
{
    if (!request || !headerName || !outValue)
        return false;
    std::array<wchar_t, 64> value{};
    DWORD sizeBytes = (DWORD)(value.size() * sizeof(wchar_t));
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, headerName, value.data(), &sizeBytes, WINHTTP_NO_HEADER_INDEX))
        return false;
    const wchar_t* p = value.data();
    while (*p == L' ' || *p == L'\t')
        ++p;
    if (*p == 0)
        return false;
    wchar_t* endPtr = nullptr;
    long long v = std::wcstoll(p, &endPtr, 10);
    if (endPtr == p)
        return false;
    *outValue = (int64_t)v;
    return true;
}

static int ReadAllResponse(HINTERNET request, std::string& outBody)
{
    outBody.clear();
    std::array<char, 8192> buf{};
    while (true) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request, &avail))
            return SFTP_READFAILED;
        if (avail == 0)
            break;
        DWORD got = 0;
        if (!WinHttpReadData(request, buf.data(), (DWORD)std::min<size_t>(buf.size(), avail), &got))
            return SFTP_READFAILED;
        if (got == 0)
            break;
        outBody.append(buf.data(), got);
    }
    return SFTP_OK;
}

static HINTERNET OpenPhpSession()
{
    HINTERNET session = WinHttpOpen(L"TC-SFTP-PHP-Agent/2.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return nullptr;
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols))) {
        WinHttpCloseHandle(session);
        return nullptr;
    }
    return session;
}

static bool ConfigurePhpRequest(HINTERNET request)
{
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    return WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy)) != FALSE;
}

// Parse HTTP Date response header to Unix seconds (0 if absent/unparseable).
static int64_t ResponseUnixTime(HINTERNET request)
{
    SYSTEMTIME st{};
    DWORD size = sizeof(st);
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_DATE | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                             WINHTTP_HEADER_NAME_BY_INDEX, &st, &size, WINHTTP_NO_HEADER_INDEX)) {
        return 0;
    }
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft))
        return 0;
    const int64_t ticks = (static_cast<int64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    return (ticks - 116444736000000000LL) / 10000000LL;
}

static int SendSimpleRequest(
    pConnectSettings cs,
    const wchar_t* method,
    const wchar_t* op,
    const std::wstring& query,
    const char* body,
    DWORD bodyLen,
    DWORD* outStatus,
    std::string* outBody,
    const char* sigPath = nullptr,
    int64_t* outServerTime = nullptr)
{
    PHP_LOG("HTTP %ls op=%ls query_len=%u", method ? method : L"", op ? op : L"", (unsigned)query.size());
    AgentUrl url;
    if (!ParseAgentUrl(cs, &url))
        return SFTP_FAILED;

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session)
        return SFTP_FAILED;
    WinHttpSetTimeouts(h.session, 15000, 15000, 60000, 60000);

    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect)
        return SFTP_FAILED;

    std::wstring object = BuildObjectPath(url.object, query);
    const bool isProbe = op && wcscmp(op, L"PROBE") == 0;
    const std::wstring headers = isProbe
        ? std::wstring(L"X-SFTP-OP: PROBE\r\n")
        : PhpAgentAuthHeaders(cs, method, op, sigPath, object, RequestDigest::memory(body, bodyLen));
    if (headers.empty())
        return SFTP_FAILED;

    h.request = WinHttpOpenRequest(h.connect, method, object.c_str(), nullptr, WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES, url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request)
        return SFTP_FAILED;

    if (!ConfigurePhpRequest(h.request)) return SFTP_FAILED;
    BOOL ok = WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L,
                                 (LPVOID)body, bodyLen, bodyLen, 0);
    if (!ok)
        return SFTP_FAILED;
    if (!WinHttpReceiveResponse(h.request, nullptr))
        return SFTP_FAILED;

    DWORD status = 0;
    if (!QueryStatus(h.request, &status))
        return SFTP_FAILED;
    if (outServerTime)
        *outServerTime = ResponseUnixTime(h.request);
    PHP_LOG("HTTP status=%lu op=%ls", (unsigned long)status, op ? op : L"");
    if (outStatus)
        *outStatus = status;
    if (outBody) {
        int rr = ReadAllResponse(h.request, *outBody);
        if (rr != SFTP_OK)
            return rr;
    }
    return SFTP_OK;
}

static bool IsHttpSuccess(DWORD code) noexcept
{
    return code >= 200 && code < 300;
}

static std::string FormatPhpTransferHttpError(DWORD code, const char* op)
{
    if (code == 401 || code == 403) {
        return PhpFmtStr(IDS_PHP_ERR_WRONG_CREDS_HTTP, "Wrong credentials for PHP Agent (HTTP {}).",
                         {std::to_string(static_cast<unsigned long>(code))});
    }
    return PhpFmtStr(IDS_PHP_ERR_REQUEST_FAILED, "PHP Agent request failed for {} (HTTP {}).",
                     {op ? op : "operation", std::to_string(static_cast<unsigned long>(code))});
}

// A failed file transfer is reported by Total Commander (or offered via Skip all);
// log details instead of opening an extra modal dialog per failed file.
static void LogPhpAgentTransferError(DWORD code, const char* op)
{
    if (code < 400)
        return;
    const std::string text = FormatPhpTransferHttpError(code, op);
    ShowStatus(text.c_str());
}

static void ReportPhpAgentHttpError(pConnectSettings cs, DWORD code, const char* op)
{
    if (!cs || !cs->feedback)
        return;
    if (code >= 400) {
        cs->feedback->ShowError(FormatPhpTransferHttpError(code, op),
                                PhpLngStr(IDS_PHP_AGENT_TITLE, "PHP Agent"));
    }
}

static bool ParseListLine(const std::string& line, WIN32_FIND_DATAW* outFd)
{
    // Format: TYPE \t SIZE \t MTIME \t BASE64_NAME
    if (!outFd || line.empty())
        return false;
    size_t p1 = line.find('\t');
    if (p1 == std::string::npos) return false;
    size_t p2 = line.find('\t', p1 + 1);
    if (p2 == std::string::npos) return false;
    size_t p3 = line.find('\t', p2 + 1);
    if (p3 == std::string::npos) return false;

    const std::string type = line.substr(0, p1);
    const std::string sizeS = line.substr(p1 + 1, p2 - p1 - 1);
    const std::string mtimeS = line.substr(p2 + 1, p3 - p2 - 1);
    const std::string b64 = line.substr(p3 + 1);
    if (b64.empty())
        return false;

    // Minimal base64 decoder for item names.
    static const int8_t dec[128] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1, 0,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
    };
    std::string nameUtf8;
    nameUtf8.reserve(b64.size());
    uint32_t buf = 0;
    int bits = 0;
    for (unsigned char c : b64) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ')
            continue;
        if (c > 127)
            continue;
        int8_t v = dec[c];
        if (v < 0)
            continue;
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            nameUtf8.push_back((char)((buf >> bits) & 0xFF));
        }
    }

    WIN32_FIND_DATAW fd{};
    fd.dwFileAttributes = (type == "D") ? FILE_ATTRIBUTE_DIRECTORY : 0;
    unsigned long long sz = _strtoui64(sizeS.c_str(), nullptr, 10);
    fd.nFileSizeHigh = (DWORD)(sz >> 32);
    fd.nFileSizeLow = (DWORD)(sz & 0xFFFFFFFFULL);
    long long mt = std::strtoll(mtimeS.c_str(), nullptr, 10);
    ConvUnixTimeToFileTime(&fd.ftLastWriteTime, mt);
    ConvUTF8toUTF16(nameUtf8.c_str(), 0, fd.cFileName, countof(fd.cFileName) - 1);
    if (!fd.cFileName[0])
        return false;
    *outFd = fd;
    return true;
}

static std::wstring BuildQueryPathOnly(const wchar_t* op, const std::string& pathUtf8)
{
    std::wstring q = L"op=";
    q += op;
    q += L"&path=";
    q += UrlEncodeUtf8(pathUtf8);
    return q;
}

static int StreamDownloadToFile(
    pConnectSettings cs,
    const std::wstring& query,
    HANDLE hLocal,
    LPCWSTR remoteName,
    LPCWSTR localName,
    const char* sigPath = nullptr)
{
    AgentUrl url;
    if (!ParseAgentUrl(cs, &url))
        return SFTP_FAILED;

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session)
        return SFTP_FAILED;
    WinHttpSetTimeouts(h.session, 15000, 15000, 60000, 60000);
    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect)
        return SFTP_FAILED;
    const std::wstring object = BuildObjectPath(url.object, query);
    h.request = WinHttpOpenRequest(h.connect, L"GET", object.c_str(), nullptr, WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES, url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request)
        return SFTP_FAILED;

    const std::wstring headers = PhpAgentAuthHeaders(cs, L"GET", L"GET", sigPath, object, RequestDigest::memory(nullptr, 0));
    if (!ConfigurePhpRequest(h.request) || headers.empty()) return SFTP_FAILED;
    if (!WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L, WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
        return SFTP_FAILED;
    if (!WinHttpReceiveResponse(h.request, nullptr))
        return SFTP_FAILED;

    DWORD code = 0;
    if (!QueryStatus(h.request, &code) || !IsHttpSuccess(code)) {
        LogPhpAgentTransferError(code, "GET");
        return SFTP_READFAILED;
    }

    int64_t loaded = 0;
    int64_t responseLength = -1;
    int64_t responseFileSize = -1;
    int64_t responseOffset = 0;
    QueryHeaderInt64(h.request, L"Content-Length", &responseLength);
    QueryHeaderInt64(h.request, L"X-SFTP-File-Size", &responseFileSize);
    QueryHeaderInt64(h.request, L"X-SFTP-Offset", &responseOffset);
    if (responseOffset < 0)
        responseOffset = 0;
    int64_t totalForPercent = responseFileSize > 0 ? responseFileSize : (responseLength > 0 ? (responseOffset + responseLength) : 0);

    std::vector<uint8_t> buf(32768);
    while (true) {
        DWORD got = 0;
        if (!WinHttpReadData(h.request, buf.data(), (DWORD)buf.size(), &got))
            return SFTP_READFAILED;
        if (got == 0)
            break;
        DWORD wr = 0;
        if (!WriteFile(hLocal, buf.data(), got, &wr, nullptr) || wr != got)
            return SFTP_WRITEFAILED;
        loaded += got;
        int percent = 0;
        if (totalForPercent > 0) {
            const int64_t done = responseOffset + loaded;
            percent = (int)((done * 100) / totalForPercent);
            if (percent < 0)
                percent = 0;
            if (percent > 100)
                percent = 100;
        }
        if (UpdatePercentBar(cs, percent, remoteName, localName))
            return SFTP_ABORT;
    }
    if (totalForPercent > 0)
        UpdatePercentBar(cs, 100, remoteName, localName);
    return SFTP_OK;
}

static int StreamUploadFromFile(
    pConnectSettings cs,
    const std::wstring& query,
    const wchar_t* method,
    bool reportHttpError,
    HANDLE hLocal,
    int64_t startOffset,
    int64_t chunkLength,
    int64_t totalFileSize,
    LPCWSTR localName,
    LPCWSTR remoteName,
    const char* sigPath = nullptr)
{
    LARGE_INTEGER li{};
    li.QuadPart = startOffset;
    if (!SetFilePointerEx(hLocal, li, nullptr, FILE_BEGIN))
        return SFTP_READFAILED;

    AgentUrl url;
    if (!ParseAgentUrl(cs, &url))
        return SFTP_FAILED;

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session)
        return SFTP_FAILED;
    WinHttpSetTimeouts(h.session, 15000, 15000, 60000, 60000);
    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect)
        return SFTP_FAILED;
    const std::wstring object = BuildObjectPath(url.object, query);
    h.request = WinHttpOpenRequest(h.connect, method ? method : L"POST", object.c_str(), nullptr, WINHTTP_NO_REFERER,
                                   WINHTTP_DEFAULT_ACCEPT_TYPES, url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request)
        return SFTP_FAILED;

    std::wstring headers = PhpAgentAuthHeaders(cs, method, L"PUT", sigPath, object, RequestDigest::file(hLocal, startOffset, chunkLength));
    headers += L"Content-Type: application/octet-stream\r\n";

    const DWORD bodyLen = (DWORD)chunkLength;
    if (!ConfigurePhpRequest(h.request) || headers.empty()) return SFTP_FAILED;
    if (!WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L, WINHTTP_NO_REQUEST_DATA, 0, bodyLen, 0))
        return SFTP_FAILED;

    INT64 sent = 0;
    const INT64 totalForPercent = totalFileSize > 0 ? totalFileSize : 0;
    std::vector<uint8_t> buf(32768);
    while (sent < chunkLength) {
        DWORD toRead = (DWORD)std::min<INT64>(buf.size(), chunkLength - sent);
        DWORD rd = 0;
        if (!ReadFile(hLocal, buf.data(), toRead, &rd, nullptr))
            return SFTP_READFAILED;
        if (rd == 0)
            break;
        DWORD wr = 0;
        if (!WinHttpWriteData(h.request, buf.data(), rd, &wr) || wr != rd)
            return SFTP_WRITEFAILED;
        sent += wr;
        int percent = 0;
        if (totalForPercent > 0) {
            const int64_t done = startOffset + sent;
            percent = (int)((done * 100) / totalForPercent);
            if (percent < 0)
                percent = 0;
            if (percent > 100)
                percent = 100;
        }
        if (UpdatePercentBar(cs, percent, localName, remoteName))
            return SFTP_ABORT;
    }

    if (!WinHttpReceiveResponse(h.request, nullptr))
        return SFTP_FAILED;
    DWORD code = 0;
    if (!QueryStatus(h.request, &code) || !IsHttpSuccess(code)) {
        if (reportHttpError)
            LogPhpAgentTransferError(code, method ? (wcscmp(method, L"PUT") == 0 ? "PUT" : "POST") : "POST");
        return SFTP_WRITEFAILED;
    }
    return SFTP_OK;
}

static int ProbeAgent(pConnectSettings cs, std::string* outBody, std::string* outError, DWORD* outStatus)
{
    if (!cs)
        return SFTP_FAILED;
    DWORD code = 0;
    std::string body;
    int64_t serverTime = 0;
    const int rc = SendSimpleRequest(cs, L"GET", L"PROBE", L"op=PROBE", nullptr, 0, &code, &body, nullptr, &serverTime);
    if (outStatus)
        *outStatus = code;
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        if (outBody)
            *outBody = std::move(body);
        return SFTP_FAILED;
    }

    int signatureVersion = 0;
    bool hmacAuth = false;
    ExtractJsonIntField(body, "signature_version", &signatureVersion);
    ExtractJsonBoolField(body, "hmac_auth", &hmacAuth);
    if (signatureVersion != 2 || !hmacAuth) {
        PHP_LOG("Agent signature_version=%d hmac_auth=%d unsupported", signatureVersion, hmacAuth ? 1 : 0);
        if (outError) {
            *outError = PhpLngStr(
                IDS_PHP_ERR_AGENT_OUTDATED,
                "The PHP Agent on the server is too old for this plugin version: it does not "
                "accept signed requests. Upload the sftp.php that comes with the plugin.");
        }
        return SFTP_FAILED;
    }

    std::string salt;
    ExtractJsonStringField(body, "salt", &salt);
    cs->php_auth_salt = std::move(salt);
    cs->php_agent_hmac = true;
    cs->php_clock_offset = serverTime > 0 ? serverTime - static_cast<int64_t>(std::time(nullptr)) : 0;
    cs->php_auth_known = true;
    PHP_LOG("Probe negotiated v2 hmac_auth=1 clock_offset=%lld", static_cast<long long>(cs->php_clock_offset));
    if (outBody)
        *outBody = std::move(body);
    return SFTP_OK;
}

static std::string DescribeValidationFailure(DWORD code, const std::string& body)
{
    std::string serverMsg;
    ExtractErrorMessage(body, &serverMsg);
    if (code == 401 || code == 403) {
        return PhpFmtStr(IDS_PHP_ERR_WRONG_CREDS_HTTP, "Wrong credentials for PHP Agent (HTTP {}).",
                         {std::to_string(static_cast<unsigned long>(code))});
    }
    if (code == 404) {
        return PhpLngStr(IDS_PHP_ERR_NOT_FOUND,
                         "PHP agent endpoint not found (HTTP 404).\nCheck URL path/filename and upload sftp.php to that location.");
    }
    if (code == 503) {
        return PhpLngStr(IDS_PHP_ERR_UNCONFIGURED,
                         "PHP agent is not configured on server (HTTP 503).\nSet AGENT_PSK / AGENT_PSK_SHA256 in sftp.php and upload again.");
    }
    if (!serverMsg.empty()) {
        return PhpFmtStr(IDS_PHP_ERR_REJECTED, "PHP Agent rejected request: {}", {serverMsg});
    }
    return PhpFmtStr(IDS_PHP_ERR_VALIDATION, "PHP Agent validation failed (HTTP {}).",
                     {std::to_string(static_cast<unsigned long>(code))});
}

} // namespace

int PhpAgentProbe(pConnectSettings cs, std::string* outErrorText)
{
    if (outErrorText)
        outErrorText->clear();
    if (sftp_debug_enabled() && cs) {
        std::string shown = cs->server;
        const size_t scheme = shown.find("://");
        const size_t hostAt = scheme == std::string::npos ? 0 : scheme + 3;
        const size_t at = shown.find('@', hostAt);
        if (at != std::string::npos && at < shown.find('/', hostAt))
            shown.erase(hostAt, at + 1 - hostAt);
        PHP_LOG("Probe start url='%s'", shown.c_str());
    }
    std::string body;
    const int rc = ProbeAgent(cs, &body, outErrorText);
    if (rc != SFTP_OK)
        return rc;
    if (cs) {
        cs->php_recommended_chunk_mib = 0;
        int recBytes = 0;
        if (ExtractJsonIntField(body, "recommended_chunk_size", &recBytes) && recBytes > 0) {
            int recMiB = recBytes / (1024 * 1024);
            if (recMiB <= 0)
                recMiB = 1;
            recMiB = std::clamp(recMiB, 1, 64);
            cs->php_recommended_chunk_mib = recMiB;
            PHP_LOG("Probe recommended chunk parsed=%d MiB", recMiB);
        }
    }
    PHP_LOG("Probe done body_len=%u", (unsigned)body.size());
    return SFTP_OK;
}

int PhpAgentValidateAuth(pConnectSettings cs, std::string& outErrorText)
{
    outErrorText.clear();
    if (cs && !cs->php_auth_known) {
        std::string probeError;
        std::string probeBody;
        DWORD probeCode = 0;
        const int probeRc = ProbeAgent(cs, &probeBody, &probeError, &probeCode);
        if (probeRc != SFTP_OK) {
            if (!probeError.empty()) {
                outErrorText = std::move(probeError);
            } else if (probeCode >= 400) {
                outErrorText = DescribeValidationFailure(probeCode, probeBody);
            } else {
                outErrorText = PhpLngStr(IDS_PHP_ERR_UNREACHABLE, "Cannot reach PHP agent endpoint.");
            }
            return probeRc;
        }
    }

    DWORD code = 0;
    std::string body;
    const int rc = SendSimpleRequest(cs, L"GET", L"LIST", L"op=LIST&path=.&format=plain", nullptr, 0, &code, &body);
    if (rc != SFTP_OK) {
        outErrorText = PhpLngStr(IDS_PHP_ERR_UNREACHABLE, "Cannot reach PHP agent endpoint.");
        return rc;
    }
    if (IsHttpSuccess(code))
        return SFTP_OK;

    outErrorText = DescribeValidationFailure(code, body);
    return SFTP_FAILED;
}

int PhpAgentListDirectoryW(pConnectSettings cs, LPCWSTR remoteDir, std::vector<WIN32_FIND_DATAW>& outEntries)
{
    outEntries.clear();
    std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteDir ? remoteDir : L".");
    DWORD code = 0;
    std::string body;
    auto doList = [&](const std::string& p) -> int {
        std::wstring query = BuildQueryPathOnly(L"LIST", p);
        query += L"&format=plain";
        return SendSimpleRequest(cs, L"GET", L"LIST", query, nullptr, 0, &code, &body, p.c_str());
    };

    int rc = doList(pathUtf8);
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        // Some sessions start in virtual/home path from SSH mode.
        // PHP agent has its own root jail, so fallback to agent root listing.
        if (code == 404 && pathUtf8 != "." && pathUtf8 != "/") {
            PHP_LOG("LIST 404 for path='%s', retrying with root", pathUtf8.c_str());
            rc = doList(".");
            if (rc != SFTP_OK)
                return rc;
        }
    }
    if (!IsHttpSuccess(code)) {
        ReportPhpAgentHttpError(cs, code, "LIST");
        return SFTP_FAILED;
    }

    size_t pos = 0;
    while (pos < body.size()) {
        size_t eol = body.find('\n', pos);
        if (eol == std::string::npos)
            eol = body.size();
        std::string line = body.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        WIN32_FIND_DATAW fd{};
        if (ParseListLine(line, &fd)) {
            if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0)
                outEntries.push_back(fd);
        }
        pos = eol + 1;
    }
    return SFTP_OK;
}

int PhpAgentDownloadFileW(pConnectSettings cs,
                          LPCWSTR remoteNameW, LPCWSTR localNameW,
                          bool alwaysOverwrite, int64_t hintedSize, bool resume)
{
    DWORD createDisposition = alwaysOverwrite ? CREATE_ALWAYS : CREATE_NEW;
    if (resume)
        createDisposition = OPEN_ALWAYS;
    HANDLE hLocal = CreateFileT(localNameW, GENERIC_WRITE, FILE_SHARE_READ, nullptr, createDisposition,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hLocal == INVALID_HANDLE_VALUE)
        return SFTP_WRITEFAILED;
    AutoFileHandle local(hLocal);

    int64_t offset = 0;
    if (resume) {
        LARGE_INTEGER li{};
        if (!GetFileSizeEx(local.get(), &li))
            return SFTP_READFAILED;
        offset = li.QuadPart;
        if (offset > 0) {
            LARGE_INTEGER seek{};
            seek.QuadPart = offset;
            SetFilePointerEx(local.get(), seek, nullptr, FILE_BEGIN);
        }
    }

    std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteNameW);
    PHP_LOG("GET normalized path='%s'", pathUtf8.c_str());
    std::wstring query = BuildQueryPathOnly(L"GET", pathUtf8);
    if (offset > 0) {
        std::array<wchar_t, 64> off{};
        _snwprintf_s(off.data(), off.size(), _TRUNCATE, L"%lld", (long long)offset);
        query += L"&offset=";
        query += off.data();
    }

    int rc = StreamDownloadToFile(cs, query, local.get(), remoteNameW, localNameW, pathUtf8.c_str());
    if (rc != SFTP_OK)
        return rc;

    if (hintedSize > 0) {
        LARGE_INTEGER li{};
        if (GetFileSizeEx(local.get(), &li) && li.QuadPart < hintedSize)
            return SFTP_PARTIAL;
    }
    return SFTP_OK;
}

int PhpAgentUploadFileW(pConnectSettings cs,
                        LPCWSTR localNameW, LPCWSTR remoteNameW, bool resume)
{
    HANDLE hLocal = CreateFileT(localNameW, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hLocal == INVALID_HANDLE_VALUE)
        return SFTP_READFAILED;
    AutoFileHandle local(hLocal);

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(local.get(), &li))
        return SFTP_READFAILED;
    int64_t localSize = li.QuadPart;

    std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteNameW);
    // Resume may be invoked against an already-visible "*.part" entry.
    // Canonicalize to the final target name to avoid creating "*.part.part".
    if (resume && pathUtf8.size() > 5 && _stricmp(pathUtf8.c_str() + pathUtf8.size() - 5, ".part") == 0) {
        pathUtf8.resize(pathUtf8.size() - 5);
    }
    PHP_LOG("PUT normalized path='%s'", pathUtf8.c_str());

    int64_t offset = 0;
    // Reuse partial data only for an explicit resume request.
    if (resume) {
        std::wstring statQuery = BuildQueryPathOnly(L"STAT", pathUtf8 + ".part");
        DWORD statCode = 0;
        std::string statBody;
        const std::string partPath = pathUtf8 + ".part";
        const int statRc = SendSimpleRequest(cs, L"GET", L"STAT", statQuery, nullptr, 0, &statCode, &statBody, partPath.c_str());
        if (statRc == SFTP_OK && IsHttpSuccess(statCode)) {
            bool isFile = false;
            int64_t partSize = 0;
            ExtractJsonBoolField(statBody, "is_file", &isFile);
            if (isFile && ExtractJsonInt64Field(statBody, "size", &partSize) && partSize > 0) {
                offset = partSize;
                if (offset > localSize)
                    offset = 0;
                PHP_LOG("PUT %sresume found .part size=%lld local=%lld",
                        resume ? "" : "auto-",
                        (long long)partSize,
                        (long long)localSize);
            }
        }
    }

    if (offset > 0) {
        const std::string partPath = pathUtf8 + ".part";
        const std::wstring query = BuildQueryPathOnly(L"HASH", partPath) + L"&algo=sha256";
        DWORD hashCode = 0; std::string hashBody, remoteHash;
        const std::string localHash = RequestDigest::file(local.get(), 0, offset);
        if (SendSimpleRequest(cs, L"GET", L"HASH", query, nullptr, 0, &hashCode, &hashBody, partPath.c_str()) != SFTP_OK ||
            !IsHttpSuccess(hashCode) || !ExtractJsonStringField(hashBody, "hash", &remoteHash) ||
            localHash.empty() || remoteHash != localHash) offset = 0;
    }
    if (localSize > 0 && offset == localSize) {
        // Upload data already present in .part, finalize only.
        // Empty (0-byte) files still need PUT below to create the .part file first.
        DWORD code = 0;
        std::wstring finOnly = BuildQueryPathOnly(L"FINALIZE", pathUtf8);
        int rc = SendSimpleRequest(cs, L"POST", L"FINALIZE", finOnly, nullptr, 0, &code, nullptr, pathUtf8.c_str());
        if (rc != SFTP_OK)
            return rc;
        if (!IsHttpSuccess(code)) {
            LogPhpAgentTransferError(code, "FINALIZE");
            return SFTP_WRITEFAILED;
        }
        UpdatePercentBar(cs, 100, localNameW, remoteNameW);
        return SFTP_OK;
    }

    int chunkMiB = cs->php_chunk_mib;
    if (chunkMiB == 0) {
        // Auto mode: prefer probe recommendation, fallback to 1 MiB.
        chunkMiB = cs->php_recommended_chunk_mib > 0 ? cs->php_recommended_chunk_mib : 1;
    }
    chunkMiB = std::clamp(chunkMiB, 1, 64);
    const int64_t chunkSize = static_cast<int64_t>(chunkMiB) * 1024 * 1024;

    auto sendChunk = [&](const std::wstring& query, int64_t start, int64_t len) -> int {
        // 0=auto, 1=POST, 2=PUT
        if (cs->php_http_mode == 1)
            return StreamUploadFromFile(cs, query, L"POST", true, local.get(), start, len, localSize, localNameW, remoteNameW, pathUtf8.c_str());
        if (cs->php_http_mode == 2)
            return StreamUploadFromFile(cs, query, L"PUT", true, local.get(), start, len, localSize, localNameW, remoteNameW, pathUtf8.c_str());

        int rc = StreamUploadFromFile(cs, query, L"POST", false, local.get(), start, len, localSize, localNameW, remoteNameW, pathUtf8.c_str());
        if (rc == SFTP_OK)
            return rc;
        return StreamUploadFromFile(cs, query, L"PUT", true, local.get(), start, len, localSize, localNameW, remoteNameW, pathUtf8.c_str());
    };

    while (offset < localSize || (localSize == 0 && offset == 0)) {
        int64_t currentChunk = std::min<int64_t>(chunkSize, localSize - offset);

        std::wstring query = BuildQueryPathOnly(L"PUT", pathUtf8);
        query += L"&part=1";
        
        std::array<wchar_t, 64> offStr{};
        _snwprintf_s(offStr.data(), offStr.size(), _TRUNCATE, L"&offset=%lld", (long long)offset);
        query += offStr.data();

        int rc = sendChunk(query, offset, currentChunk);
        if (rc != SFTP_OK)
            return rc;
            
        offset += currentChunk;
        if (localSize == 0) break; // empty file
    }

    DWORD code = 0;
    std::wstring fin = BuildQueryPathOnly(L"FINALIZE", pathUtf8);
    int rc = SendSimpleRequest(cs, L"POST", L"FINALIZE", fin, nullptr, 0, &code, nullptr, pathUtf8.c_str());
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        LogPhpAgentTransferError(code, "FINALIZE");
        return SFTP_WRITEFAILED;
    }
    if (localSize > 0)
        UpdatePercentBar(cs, 100, localNameW, remoteNameW);
    return SFTP_OK;
}

int PhpAgentCreateDirectoryW(pConnectSettings cs, LPCWSTR remoteDirW)
{
    std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteDirW);
    DWORD code = 0;
    std::wstring q = BuildQueryPathOnly(L"MKDIR", pathUtf8);
    int rc = SendSimpleRequest(cs, L"POST", L"MKDIR", q, nullptr, 0, &code, nullptr, pathUtf8.c_str());
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        ReportPhpAgentHttpError(cs, code, "MKDIR");
        return SFTP_FAILED;
    }
    return SFTP_OK;
}

int PhpAgentFileExistsW(pConnectSettings cs, LPCWSTR path)
{
    const std::string utf8 = NormalizePhpRemotePath(cs, path);
    DWORD code = 0;
    if (SendSimpleRequest(cs, L"GET", L"STAT", BuildQueryPathOnly(L"STAT", utf8),
                          nullptr, 0, &code, nullptr, utf8.c_str()) != SFTP_OK)
        return -1;
    return IsHttpSuccess(code) ? 1 : code == 404 ? 0 : -1;
}

int PhpAgentRenameMoveFileW(pConnectSettings cs, LPCWSTR oldNameW, LPCWSTR newNameW, bool overwrite)
{
    std::string oldUtf8 = NormalizePhpRemotePath(cs, oldNameW);
    std::string newUtf8 = NormalizePhpRemotePath(cs, newNameW);
    std::wstring q = L"op=RENAME&from=" + UrlEncodeUtf8(oldUtf8) + L"&to=" + UrlEncodeUtf8(newUtf8);
    q += overwrite ? L"&overwrite=1" : L"&overwrite=0";
    DWORD code = 0;
    int rc = SendSimpleRequest(cs, L"POST", L"RENAME", q, nullptr, 0, &code, nullptr);
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        ReportPhpAgentHttpError(cs, code, "RENAME");
        return SFTP_FAILED;
    }
    return SFTP_OK;
}

int PhpAgentDeleteFileW(pConnectSettings cs, LPCWSTR remoteNameW, bool isdir)
{
    std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteNameW);
    std::wstring q = BuildQueryPathOnly(isdir ? L"RMDIR" : L"DELETE", pathUtf8);
    DWORD code = 0;
    int rc = SendSimpleRequest(cs, L"POST", isdir ? L"RMDIR" : L"DELETE", q, nullptr, 0, &code, nullptr, pathUtf8.c_str());
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        ReportPhpAgentHttpError(cs, code, isdir ? "RMDIR" : "DELETE");
        return SFTP_FAILED;
    }
    return SFTP_OK;
}

// ---------------------------------------------------------------------------
// TAR streaming download (PHP Agent php_tar mode)
// ---------------------------------------------------------------------------

namespace {

struct TarRawHeader {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char checksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char pad[12];
};
static_assert(sizeof(TarRawHeader) == 512, "TarRawHeader must be 512 bytes");

static bool TarIsZeroBlock(const uint8_t* p)
{
    for (int i = 0; i < 512; ++i)
        if (p[i]) return false;
    return true;
}

static int64_t TarParseOctal(const char* s, int len)
{
    int64_t v = 0;
    for (int i = 0; i < len; ++i) {
        if (s[i] == ' ' || s[i] == '\0') break;
        if (s[i] >= '0' && s[i] <= '7')
            v = v * 8 + (s[i] - '0');
    }
    return v;
}

static bool TarIsSafePath(const std::string& p)
{
    if (p.empty() || p[0] == '/') return false;
    size_t i = 0;
    while (i <= p.size()) {
        size_t slash = p.find('/', i);
        if (slash == std::string::npos) slash = p.size();
        std::string_view comp(p.data() + i, slash - i);
        if (comp == ".." || comp == ".") return false;
        i = slash + 1;
    }
    return true;
}

static bool TarEnsureDirW(const std::wstring& path)
{
    std::wstring p = path;
    while (!p.empty() && (p.back() == L'\\' || p.back() == L'/'))
        p.pop_back();
    if (p.empty()) return true;
    DWORD attr = GetFileAttributesW(p.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES)
        return !!(attr & FILE_ATTRIBUTE_DIRECTORY);
    size_t sep = p.rfind(L'\\');
    if (sep == std::wstring::npos) sep = p.rfind(L'/');
    if (sep != std::wstring::npos && !TarEnsureDirW(p.substr(0, sep)))
        return false;
    return CreateDirectoryW(p.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

// Buffered HTTP reader вЂ” keeps at least 512 KB in flight
struct TarReader {
    HINTERNET req;
    std::vector<uint8_t> buf;
    size_t pos = 0, end_ = 0;
    bool eof_ = false;

    explicit TarReader(HINTERNET r) : req(r), buf(512 * 1024) {}

    bool fill(size_t need) {
        while (!eof_ && (end_ - pos) < need) {
            if (pos > 0) {
                memmove(buf.data(), buf.data() + pos, end_ - pos);
                end_ -= pos;
                pos = 0;
            }
            if (end_ + need > buf.size())
                buf.resize(end_ + need + 64 * 1024);
            DWORD got = 0;
            if (!WinHttpReadData(req, buf.data() + end_,
                                 (DWORD)(buf.size() - end_), &got) || got == 0)
                eof_ = true;
            else
                end_ += got;
        }
        return (end_ - pos) >= need;
    }

    const uint8_t* peek(size_t n) { return fill(n) ? buf.data() + pos : nullptr; }
    void advance(size_t n) { pos += n; }
    void skip(size_t n) {
        while (n > 0) {
            if (pos >= end_) { if (!fill(1)) return; }
            size_t avail = end_ - pos;
            size_t s = n < avail ? n : avail;
            pos += s; n -= s;
        }
    }
};

} // namespace

int PhpAgentDownloadDirAsTar(pConnectSettings cs, LPCWSTR remoteDirW, LPCWSTR localDirW, bool overwrite)
{
    if (!cs || !remoteDirW || !localDirW)
        return SFTP_FAILED;

    AgentUrl url;
    if (!ParseAgentUrl(cs, &url))
        return SFTP_FAILED;

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session) return SFTP_FAILED;
    WinHttpSetTimeouts(h.session, 15000, 15000, 300000, 300000);
    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect) return SFTP_FAILED;

    const std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteDirW);
    const std::wstring query   = L"op=TAR_STREAM&path=" + UrlEncodeUtf8(pathUtf8);
    const std::wstring object  = BuildObjectPath(url.object, query);
    h.request = WinHttpOpenRequest(h.connect, L"GET", object.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request) return SFTP_FAILED;

    const std::wstring headers = PhpAgentAuthHeaders(cs, L"GET", L"TAR_STREAM", pathUtf8.c_str(), object, RequestDigest::memory(nullptr, 0));
    if (!ConfigurePhpRequest(h.request) || headers.empty()) return SFTP_FAILED;
    if (!WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
        return SFTP_FAILED;
    if (!WinHttpReceiveResponse(h.request, nullptr))
        return SFTP_FAILED;

    DWORD httpCode = 0;
    if (!QueryStatus(h.request, &httpCode) || !IsHttpSuccess(httpCode)) {
        PHP_LOG("TAR_STREAM HTTP status=%lu", (unsigned long)httpCode);
        return SFTP_FAILED;
    }

    int64_t totalBytes = 0;
    QueryHeaderInt64(h.request, L"Content-Length", &totalBytes);

    if (!CreateDirectoryW(localDirW, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        return SFTP_WRITEFAILED;

    std::wstring localRoot = localDirW;
    while (!localRoot.empty() && (localRoot.back() == L'\\' || localRoot.back() == L'/'))
        localRoot.pop_back();

    TarReader reader(h.request);
    int64_t bytesRead = 0;
    std::string pendingLongName;

    for (;;) {
        const uint8_t* hdrPtr = reader.peek(512);
        if (!hdrPtr) return SFTP_READFAILED;
        reader.advance(512);
        bytesRead += 512;

        if (TarIsZeroBlock(hdrPtr)) {
            const uint8_t* hdr2 = reader.peek(512);
            if (hdr2 && TarIsZeroBlock(hdr2)) { reader.advance(512); }
            break;
        }

        const auto* hdr = reinterpret_cast<const TarRawHeader*>(hdrPtr);
        const int64_t fileSize = TarParseOctal(hdr->size, 12);
        const char    typeflag = hdr->typeflag;

        // Build full path (ustar prefix + name)
        std::string entryPath;
        if (hdr->prefix[0] != '\0') {
            entryPath.assign(hdr->prefix, strnlen(hdr->prefix, 155));
            entryPath += '/';
        }
        entryPath += std::string(hdr->name, strnlen(hdr->name, 100));

        // GNU long name: data block contains the real filename
        if (typeflag == 'L') {
            if (fileSize > 0) {
                std::string longBuf(static_cast<size_t>(fileSize), '\0');
                size_t rem = longBuf.size(), off = 0;
                while (rem > 0) {
                    size_t want = rem < 65536 ? rem : 65536;
                    const uint8_t* p = reader.peek(want);
                    if (!p) { rem = 0; break; }
                    memcpy(longBuf.data() + off, p, want);
                    reader.advance(want);
                    bytesRead += (int64_t)want;
                    off += want; rem -= want;
                }
                const int64_t padded = ((fileSize + 511) / 512) * 512;
                const int64_t pad    = padded - (int64_t)off;
                if (pad > 0) { reader.skip((size_t)pad); bytesRead += pad; }
                while (!longBuf.empty() && longBuf.back() == '\0') longBuf.pop_back();
                pendingLongName = std::move(longBuf);
            }
            continue;
        }

        if (!pendingLongName.empty()) {
            entryPath = std::move(pendingLongName);
            pendingLongName.clear();
        }

        // Progress (also enables abort even when Content-Length is missing).
        int pct = 0;
        if (totalBytes > 0) {
            pct = (int)(bytesRead * 100 / totalBytes);
            if (pct > 100) pct = 100;
        }
        if (UpdatePercentBar(cs, pct, remoteDirW, localDirW))
            return SFTP_ABORT;

        // Normalise and sanitise path
        std::replace(entryPath.begin(), entryPath.end(), '\\', '/');
        while (!entryPath.empty() && entryPath[0] == '/') entryPath.erase(entryPath.begin());
        const bool isDirEntry = (typeflag == '5');
        while (!entryPath.empty() && entryPath.back() == '/') entryPath.pop_back();

        if (entryPath.empty() || !TarIsSafePath(entryPath)) {
            reader.skip((size_t)(((fileSize + 511) / 512) * 512));
            bytesRead += ((fileSize + 511) / 512) * 512;
            continue;
        }

        std::wstring localPath = localRoot + L'\\' + unicode_util::utf8_to_wstring(entryPath);
        std::replace(localPath.begin(), localPath.end(), L'/', L'\\');

        if (isDirEntry) {
            TarEnsureDirW(localPath);
            if (fileSize > 0) {
                reader.skip((size_t)(((fileSize + 511) / 512) * 512));
                bytesRead += ((fileSize + 511) / 512) * 512;
            }
            continue;
        }

        // Create parent directories
        {
            size_t sep = localPath.rfind(L'\\');
            if (sep != std::wstring::npos) TarEnsureDirW(localPath.substr(0, sep));
        }

        const DWORD createDisp = overwrite ? CREATE_ALWAYS : CREATE_NEW;
        HANDLE hf = CreateFileW(localPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                createDisp, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);

        const int64_t paddedSize = ((fileSize + 511) / 512) * 512;

        if (hf == INVALID_HANDLE_VALUE) {
            reader.skip((size_t)paddedSize);
            bytesRead += paddedSize;
            continue;
        }
        AutoFileHandle localFile(hf);

        int64_t remaining = fileSize;
        while (remaining > 0) {
            size_t want = (size_t)(remaining < 65536 ? remaining : 65536);
            const uint8_t* p = reader.peek(want);
            if (!p) return SFTP_READFAILED;
            DWORD wr = 0;
            if (!WriteFile(localFile.get(), p, (DWORD)want, &wr, nullptr) || wr != want)
                return SFTP_WRITEFAILED;
            reader.advance(want);
            bytesRead += (int64_t)want;
            remaining -= (int64_t)want;
        }
        // Skip padding
        const int64_t dataConsumed = fileSize - remaining;
        const int64_t pad = paddedSize - dataConsumed;
        if (pad > 0) { reader.skip((size_t)pad); bytesRead += pad; }
    }

    UpdatePercentBar(cs, 100, remoteDirW, localDirW);
    return SFTP_OK;
}

// ---------------------------------------------------------------------------
// TAR streaming upload (PHP Agent php_tar mode)
// ---------------------------------------------------------------------------

namespace {

static std::array<uint8_t, 512> BuildTarUploadHeader(const std::string& name, int64_t size, time_t mtime, char type)
{
    std::array<uint8_t, 512> blk{};
    if (size > INT64_C(8589934591)) size = 0; // POSIX ustar limit: 11 octal digits = max ~8 GiB
    const size_t nameLen = std::min<size_t>(name.size(), 99);
    memcpy(blk.data() + 0, name.c_str(), nameLen);
    const char* mode = (type == '5') ? "0000755" : "0000644";
    memcpy(blk.data() + 100, mode, 7);
    memcpy(blk.data() + 108, "0000000", 7);
    memcpy(blk.data() + 116, "0000000", 7);
    char szbuf[12] = {};
    snprintf(szbuf, sizeof(szbuf), "%011llo", (unsigned long long)(uint64_t)size);
    memcpy(blk.data() + 124, szbuf, 11);
    char mtbuf[12] = {};
    snprintf(mtbuf, sizeof(mtbuf), "%011llo", (unsigned long long)(uint64_t)(time_t)mtime);
    memcpy(blk.data() + 136, mtbuf, 11);
    memset(blk.data() + 148, ' ', 8);
    blk[156] = (uint8_t)type;
    memcpy(blk.data() + 257, "ustar", 5);
    memcpy(blk.data() + 263, "00", 2);
    unsigned int chksum = 0;
    for (int i = 0; i < 512; ++i) chksum += blk[i];
    char ckbuf[8] = {};
    snprintf(ckbuf, 7, "%06o", chksum);
    ckbuf[7] = ' ';
    memcpy(blk.data() + 148, ckbuf, 8);
    return blk;
}

} // namespace

struct TarUploadSession {
    pConnectSettings          cs = nullptr;
    std::wstring              remoteBaseRel;
    std::vector<TarUploadEntry> entries;
    bool                      active = false;
};

static std::unordered_map<DWORD, TarUploadSession> s_tarSessions;
// Serialises all TAR batch-session maps (upload + download). TC may drive
// PUT/GET_MULTI from background transfer threads while the main thread
// touches its own session concurrently.
static std::mutex s_tarSessionsMu;

void TarUploadSessionBegin(pConnectSettings cs)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    auto& sess = s_tarSessions[GetCurrentThreadId()];
    if (sess.active && sess.cs == nullptr && cs != nullptr) {
        sess.cs = cs;
        return;
    }
    sess.cs = cs;
    sess.remoteBaseRel.clear();
    sess.entries.clear();
    sess.active = true;
}

void TarUploadSessionClear()
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    s_tarSessions.erase(GetCurrentThreadId());
}

bool TarUploadSessionIsActive(pConnectSettings cs)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    const auto it = s_tarSessions.find(GetCurrentThreadId());
    if (it == s_tarSessions.end()) return false;
    return it->second.active && (cs == nullptr || it->second.cs == cs);
}

bool TarUploadSessionQueue(pConnectSettings cs, LPCWSTR localPath, const char* remotePath)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    const auto it = s_tarSessions.find(GetCurrentThreadId());
    if (it == s_tarSessions.end()) return false;
    auto& sess = it->second;
    if (!sess.active || !cs || !localPath || !remotePath)
        return false;
    if (sess.cs == nullptr)
        sess.cs = cs;
    else if (sess.cs != cs)
        return false;

    std::string remoteA = remotePath;
    for (char& c : remoteA) if (c == '\\') c = '/';
    while (!remoteA.empty() && remoteA.front() == '/')
        remoteA.erase(remoteA.begin());
    if (remoteA.empty()) return false;

    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(localPath, GetFileExInfoStandard, &fad))
        return false;

    TarUploadEntry e;
    e.localPath = localPath;
    e.tarName   = std::move(remoteA);
    e.isDir     = !!(fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    if (!e.isDir) {
        LARGE_INTEGER sz;
        sz.LowPart  = fad.nFileSizeLow;
        sz.HighPart = (LONG)fad.nFileSizeHigh;
        e.fileSize  = sz.QuadPart;
    }
    ULARGE_INTEGER ull;
    ull.LowPart  = fad.ftLastWriteTime.dwLowDateTime;
    ull.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    e.mtime = (time_t)((ull.QuadPart - 116444736000000000ULL) / 10000000ULL);
    sess.entries.push_back(std::move(e));
    return true;
}

int TarUploadSessionExecuteAndClear()
{
    pConnectSettings cs = nullptr;
    std::vector<TarUploadEntry> entries;
    {
        std::lock_guard<std::mutex> lk(s_tarSessionsMu);
        const auto it = s_tarSessions.find(GetCurrentThreadId());
        if (it == s_tarSessions.end() || !it->second.active) return SFTP_OK;
        cs      = it->second.cs;
        entries = std::move(it->second.entries);
        s_tarSessions.erase(it);
    }
    if (!cs || entries.empty()) return SFTP_OK;

    // Compute longest common directory prefix across all queued entries so
    // files spanning multiple subdirectories land at their intended paths.
    auto dirOf = [](const std::string& p) -> std::string {
        const size_t slash = p.rfind('/');
        return (slash == std::string::npos) ? std::string() : p.substr(0, slash);
    };
    std::string commonDir = dirOf(entries[0].tarName);
    for (size_t i = 1; i < entries.size() && !commonDir.empty(); ++i) {
        const std::string d = dirOf(entries[i].tarName);
        while (!commonDir.empty()) {
            if (d.size() == commonDir.size() && d == commonDir)
                break;
            if (d.size() > commonDir.size() &&
                d.compare(0, commonDir.size(), commonDir) == 0 &&
                d[commonDir.size()] == '/')
                break;
            const size_t slash = commonDir.rfind('/');
            commonDir = (slash == std::string::npos) ? std::string() : commonDir.substr(0, slash);
        }
    }

    const std::wstring remoteBase = commonDir.empty()
        ? std::wstring(L".")
        : unicode_util::utf8_to_wstring(commonDir);
    if (!commonDir.empty()) {
        const size_t stripLen = commonDir.size() + 1;
        for (auto& e : entries) {
            if (e.tarName.size() > stripLen)
                e.tarName.erase(0, stripLen);
        }
    }

    // Network I/O runs WITHOUT the lock so concurrent transfers are not blocked.
    return PhpAgentUploadDirAsTar(cs, remoteBase.c_str(), entries);
}

// ---------------------------------------------------------------------------
// TAR batch download (PHP Agent php_tar mode)
// ---------------------------------------------------------------------------

struct TarDownloadSession {
    pConnectSettings              cs = nullptr;
    std::vector<TarDownloadEntry> entries;
    bool                          active = false;
};

static std::unordered_map<DWORD, TarDownloadSession> s_tarDlSessions;

void TarDownloadSessionBegin(pConnectSettings cs)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    auto& sess = s_tarDlSessions[GetCurrentThreadId()];
    if (sess.active && sess.cs == nullptr && cs != nullptr) {
        sess.cs = cs;
        return;
    }
    sess.cs = cs;
    sess.entries.clear();
    sess.active = true;
}

void TarDownloadSessionClear()
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    s_tarDlSessions.erase(GetCurrentThreadId());
}

bool TarDownloadSessionIsActive(pConnectSettings cs)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    const auto it = s_tarDlSessions.find(GetCurrentThreadId());
    if (it == s_tarDlSessions.end()) return false;
    return it->second.active && (cs == nullptr || it->second.cs == cs);
}

bool TarDownloadSessionQueue(pConnectSettings cs, LPCWSTR localPath, LPCWSTR remotePath)
{
    std::lock_guard<std::mutex> lk(s_tarSessionsMu);
    const auto it = s_tarDlSessions.find(GetCurrentThreadId());
    if (it == s_tarDlSessions.end()) return false;
    auto& sess = it->second;
    if (!sess.active || !cs || !localPath || !remotePath)
        return false;
    if (sess.cs == nullptr)
        sess.cs = cs;
    else if (sess.cs != cs)
        return false;

    TarDownloadEntry e;
    e.remotePath = NormalizePhpRemotePath(cs, remotePath);
    if (e.remotePath.empty() || e.remotePath == ".") return false;
    e.localPath = localPath;
    sess.entries.push_back(std::move(e));
    return true;
}

int TarDownloadSessionExecuteAndClear()
{
    pConnectSettings cs = nullptr;
    std::vector<TarDownloadEntry> entries;
    {
        std::lock_guard<std::mutex> lk(s_tarSessionsMu);
        const auto it = s_tarDlSessions.find(GetCurrentThreadId());
        if (it == s_tarDlSessions.end() || !it->second.active) return SFTP_OK;
        cs      = it->second.cs;
        entries = std::move(it->second.entries);
        s_tarDlSessions.erase(it);
    }
    if (!cs || entries.empty()) return SFTP_OK;
    // Network I/O runs WITHOUT the lock (see TarUploadSessionExecuteAndClear).
    return PhpAgentDownloadFilesAsTar(cs, entries);
}

int PhpAgentDownloadFilesAsTar(pConnectSettings cs, const std::vector<TarDownloadEntry>& entries)
{
    if (!cs || entries.empty())
        return SFTP_OK;

    // Build lookup map: remotePath -> localPath, and POST body (one path per line)
    std::unordered_map<std::string, std::wstring> pathMap;
    std::string postBody;
    pathMap.reserve(entries.size());
    for (const auto& e : entries) {
        pathMap[e.remotePath] = e.localPath;
        postBody += e.remotePath;
        postBody += '\n';
    }

    PHP_LOG("TAR_PACK download start entries=%u bodyLen=%u", (unsigned)entries.size(), (unsigned)postBody.size());
    ShowStatusId(IDS_LOG_TAR_UPLOAD, (" " + std::to_string(entries.size())).c_str(), true);

    AgentUrl url;
    if (!ParseAgentUrl(cs, &url)) {
        PHP_LOG("TAR_PACK ParseAgentUrl failed");
        return SFTP_FAILED;
    }
    PHP_LOG("TAR_PACK url host=%ls port=%u obj=%ls secure=%d",
            url.host.c_str(), url.port, url.object.c_str(), url.secure ? 1 : 0);

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session) { PHP_LOG("TAR_PACK WinHttpOpen failed gle=%lu", GetLastError()); return SFTP_FAILED; }
    WinHttpSetTimeouts(h.session, 15000, 15000, 300000, 300000);
    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect) { PHP_LOG("TAR_PACK WinHttpConnect failed gle=%lu", GetLastError()); return SFTP_FAILED; }

    const std::wstring object = BuildObjectPath(url.object, L"op=TAR_PACK");
    h.request = WinHttpOpenRequest(h.connect, L"POST", object.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request) { PHP_LOG("TAR_PACK WinHttpOpenRequest failed gle=%lu", GetLastError()); return SFTP_FAILED; }

    std::wstring headers = PhpAgentAuthHeaders(cs, L"POST", L"TAR_PACK", nullptr, object, RequestDigest::memory(postBody.data(), postBody.size()));
    headers += L"Content-Type: text/plain\r\n";
    if (!ConfigurePhpRequest(h.request) || headers.empty()) return SFTP_FAILED;
    if (!WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L,
                            WINHTTP_NO_REQUEST_DATA, 0, (DWORD)postBody.size(), 0)) {
        PHP_LOG("TAR_PACK WinHttpSendRequest failed gle=%lu", GetLastError());
        return SFTP_FAILED;
    }
    DWORD wr = 0;
    if (!WinHttpWriteData(h.request, postBody.c_str(), (DWORD)postBody.size(), &wr)) {
        PHP_LOG("TAR_PACK WinHttpWriteData failed gle=%lu", GetLastError());
        return SFTP_FAILED;
    }
    if (!WinHttpReceiveResponse(h.request, nullptr)) {
        PHP_LOG("TAR_PACK WinHttpReceiveResponse failed gle=%lu", GetLastError());
        return SFTP_FAILED;
    }

    DWORD httpCode = 0;
    if (!QueryStatus(h.request, &httpCode) || !IsHttpSuccess(httpCode)) {
        PHP_LOG("TAR_PACK HTTP status=%lu", (unsigned long)httpCode);
        return SFTP_FAILED;
    }
    PHP_LOG("TAR_PACK HTTP status=%lu OK", (unsigned long)httpCode);

    TarReader reader(h.request);
    std::string pendingLongName;
    int filesExtracted = 0;
    const int totalFiles = (int)pathMap.size();

    for (;;) {
        const uint8_t* hdrPtr = reader.peek(512);
        if (!hdrPtr) break;
        reader.advance(512);

        if (TarIsZeroBlock(hdrPtr)) {
            const uint8_t* hdr2 = reader.peek(512);
            if (hdr2 && TarIsZeroBlock(hdr2)) { reader.advance(512); }
            break;
        }

        const auto* hdr    = reinterpret_cast<const TarRawHeader*>(hdrPtr);
        const int64_t fileSize  = TarParseOctal(hdr->size, 12);
        const char    typeflag  = hdr->typeflag;

        std::string entryPath;
        if (hdr->prefix[0] != '\0') {
            entryPath.assign(hdr->prefix, strnlen(hdr->prefix, 155));
            entryPath += '/';
        }
        entryPath += std::string(hdr->name, strnlen(hdr->name, 100));

        if (typeflag == 'L') {
            if (fileSize > 0) {
                std::string longBuf(static_cast<size_t>(fileSize), '\0');
                size_t rem = longBuf.size(), off = 0;
                while (rem > 0) {
                    size_t want = rem < 65536 ? rem : 65536;
                    const uint8_t* p = reader.peek(want);
                    if (!p) { rem = 0; break; }
                    memcpy(longBuf.data() + off, p, want);
                    reader.advance(want);
                    off += want; rem -= want;
                }
                const int64_t padded = ((fileSize + 511) / 512) * 512;
                const int64_t pad    = padded - (int64_t)off;
                if (pad > 0) reader.skip((size_t)pad);
                while (!longBuf.empty() && longBuf.back() == '\0') longBuf.pop_back();
                pendingLongName = std::move(longBuf);
            }
            continue;
        }

        if (!pendingLongName.empty()) {
            entryPath = std::move(pendingLongName);
            pendingLongName.clear();
        }

        std::replace(entryPath.begin(), entryPath.end(), '\\', '/');
        while (!entryPath.empty() && entryPath[0] == '/') entryPath.erase(entryPath.begin());
        const bool isDirEntry = (typeflag == '5');
        while (!entryPath.empty() && entryPath.back() == '/') entryPath.pop_back();

        const int64_t paddedSize = ((fileSize + 511) / 512) * 512;

        if (isDirEntry || entryPath.empty()) {
            if (paddedSize > 0) reader.skip((size_t)paddedSize);
            continue;
        }

        // Progress
        if (totalFiles > 0) {
            const int pct = filesExtracted * 100 / totalFiles;
            if (UpdatePercentBar(cs, pct, nullptr, nullptr))
                return SFTP_ABORT;
        }

        auto it = pathMap.find(entryPath);
        if (it == pathMap.end()) {
            reader.skip((size_t)paddedSize);
            continue;
        }
        const std::wstring& localPath = it->second;

        {
            const size_t sep = localPath.rfind(L'\\');
            if (sep != std::wstring::npos) TarEnsureDirW(localPath.substr(0, sep));
        }

        HANDLE hf = CreateFileW(localPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (hf == INVALID_HANDLE_VALUE) {
            reader.skip((size_t)paddedSize);
            continue;
        }
        AutoFileHandle localFile(hf);

        int64_t remaining = fileSize;
        while (remaining > 0) {
            size_t want = (size_t)(remaining < 65536 ? remaining : 65536);
            const uint8_t* p = reader.peek(want);
            if (!p) return SFTP_READFAILED;
            DWORD wr = 0;
            if (!WriteFile(localFile.get(), p, (DWORD)want, &wr, nullptr) || wr != want)
                return SFTP_WRITEFAILED;
            reader.advance(want);
            remaining -= (int64_t)want;
        }
        const int64_t pad = paddedSize - fileSize;
        if (pad > 0) reader.skip((size_t)pad);
        ++filesExtracted;
    }

    UpdatePercentBar(cs, 100, nullptr, nullptr);
    PHP_LOG("TAR_PACK download done files=%d", filesExtracted);
    return SFTP_OK;
}

int PhpAgentUploadDirAsTar(pConnectSettings cs, LPCWSTR remoteDirW,
                            const std::vector<TarUploadEntry>& entries)
{
    if (!cs || !remoteDirW || entries.empty())
        return SFTP_OK;

    // --- Pass 1: compute total TAR stream size for Content-Length ---
    int64_t totalTarSize = 0;
    for (const auto& e : entries) {
        // POSIX ustar limit: 11 octal digits = max ~8 GiB. Oversized files are
        // skipped cleanly in pass 2 вЂ” exclude them from Content-Length here too,
        // otherwise the declared length would not match the written stream.
        if (!e.isDir && e.fileSize > INT64_C(8589934591))
            continue;
        if (e.tarName.size() > 99) {
            int64_t lnameDataSize = (int64_t)e.tarName.size() + 1;
            totalTarSize += 512 + ((lnameDataSize + 511) / 512) * 512;
        }
        totalTarSize += 512; // entry header
        if (!e.isDir)
            totalTarSize += ((e.fileSize + 511) / 512) * 512;
    }
    totalTarSize += 1024; // end-of-archive

    ShowStatusId(IDS_LOG_TAR_UPLOAD, (" " + std::to_string(entries.size())).c_str(), true);
    PHP_LOG("TAR_EXTRACT upload start entries=%u size=%lld", (unsigned)entries.size(), (long long)totalTarSize);

    // --- Setup WinHTTP ---
    AgentUrl url;
    if (!ParseAgentUrl(cs, &url))
        return SFTP_FAILED;

    HttpHandles h;
    h.session = OpenPhpSession();
    if (!h.session) return SFTP_FAILED;
    WinHttpSetTimeouts(h.session, 15000, 15000, 300000, 300000);
    h.connect = WinHttpConnect(h.session, url.host.c_str(), url.port, 0);
    if (!h.connect) return SFTP_FAILED;

    const std::string pathUtf8 = NormalizePhpRemotePath(cs, remoteDirW);
    const std::wstring query   = L"op=TAR_EXTRACT&path=" + UrlEncodeUtf8(pathUtf8);
    const std::wstring object  = BuildObjectPath(url.object, query);
    h.request = WinHttpOpenRequest(h.connect, L"POST", object.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                   url.secure ? WINHTTP_FLAG_SECURE : 0);
    if (!h.request) return SFTP_FAILED;

    std::array<wchar_t, MAX_PATH> tempDir{}, tempFile{};
    if (!GetTempPathW(static_cast<DWORD>(tempDir.size()), tempDir.data()) ||
        !GetTempFileNameW(tempDir.data(), L"sft", 0, tempFile.data())) return SFTP_WRITEFAILED;
    AutoFileHandle spool(CreateFileW(tempFile.data(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
    if (spool.get() == INVALID_HANDLE_VALUE) { DeleteFileW(tempFile.data()); return SFTP_WRITEFAILED; }
    RequestDigest bodyDigest;
    auto writeRaw = [&](const void* data, DWORD len) -> bool {
        DWORD written = 0;
        return bodyDigest.add(data, len) && WriteFile(spool.get(), data, len, &written, nullptr) && written == len;
    };
    auto writeBlock = [&](const std::array<uint8_t, 512>& block) { return writeRaw(block.data(), 512); };
    static const std::array<uint8_t, 512> s_zeroBlock{};

    // --- Pass 2: stream TAR blocks ---
    const int totalFiles = (int)entries.size();
    int filesDone = 0;

    for (const auto& e : entries) {
        if (UpdatePercentBar(cs, (filesDone * 100) / std::max<int>(1, totalFiles),
                             e.localPath.c_str(), remoteDirW))
            return SFTP_ABORT;

        // Skip files exceeding the ustar size field. Writing a zero-size
        // header followed by the full data would desynchronise the entire
        // TAR stream and corrupt every entry after this one.
        if (!e.isDir && e.fileSize > INT64_C(8589934591)) {
            PHP_LOG("TAR_EXTRACT skip >8GiB file '%ls' (%lld bytes)",
                    e.localPath.c_str(), (long long)e.fileSize);
            ++filesDone;
            continue;
        }

        // GNU LongLink if needed
        if (e.tarName.size() > 99) {
            std::string lnameData = e.tarName + '\0';
            int64_t lnamePadded   = ((int64_t)lnameData.size() + 511) / 512 * 512;
            auto lhdr = BuildTarUploadHeader("././@LongLink", (int64_t)lnameData.size(), 0, 'L');
            if (!writeBlock(lhdr)) return SFTP_WRITEFAILED;
            if (!writeRaw(lnameData.c_str(), (DWORD)lnameData.size())) return SFTP_WRITEFAILED;
            int64_t pad = lnamePadded - (int64_t)lnameData.size();
            if (pad > 0) {
                if (!writeRaw(s_zeroBlock.data(), (DWORD)pad)) return SFTP_WRITEFAILED;
            }
        }

        // Entry header (dir names must end with '/')
        std::string entryName = e.tarName.substr(0, 99);
        if (e.isDir && !entryName.empty() && entryName.back() != '/')
            entryName += '/';
        auto hdrBlk = BuildTarUploadHeader(entryName, e.fileSize, e.mtime, e.isDir ? '5' : '0');
        if (!writeBlock(hdrBlk)) return SFTP_WRITEFAILED;

        // File data
        if (!e.isDir && e.fileSize > 0) {
            AutoFileHandle lf(CreateFileW(e.localPath.c_str(), GENERIC_READ,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                          OPEN_EXISTING,
                                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                                          nullptr));
            const int64_t paddedSize = ((e.fileSize + 511) / 512) * 512;
            if (lf.get() == INVALID_HANDLE_VALUE) {
                // Write zeros in place of unreadable file to preserve Content-Length
                std::vector<uint8_t> zeros((size_t)std::min<int64_t>(paddedSize, 65536), 0);
                int64_t rem = paddedSize;
                while (rem > 0) {
                    DWORD chunk = (DWORD)std::min<int64_t>(rem, (int64_t)zeros.size());
                    if (!writeRaw(zeros.data(), chunk)) return SFTP_WRITEFAILED;
                    rem -= chunk;
                }
            } else {
                std::vector<uint8_t> buf(65536);
                int64_t remaining = e.fileSize;
                while (remaining > 0) {
                    DWORD toRead = (DWORD)std::min<int64_t>(remaining, (int64_t)buf.size());
                    DWORD rd = 0;
                    if (!ReadFile(lf.get(), buf.data(), toRead, &rd, nullptr) || rd == 0)
                        return SFTP_READFAILED;
                    if (!writeRaw(buf.data(), rd)) return SFTP_WRITEFAILED;
                    remaining -= rd;
                }
                int64_t pad = paddedSize - e.fileSize;
                if (pad > 0) {
                    if (!writeRaw(s_zeroBlock.data(), (DWORD)pad)) return SFTP_WRITEFAILED;
                }
            }
        }
        ++filesDone;
    }

    // End-of-archive: two zero blocks
    if (!writeBlock(s_zeroBlock) || !writeBlock(s_zeroBlock))
        return SFTP_WRITEFAILED;

    const std::string bodyHash = bodyDigest.finish();
    std::wstring headers = PhpAgentAuthHeaders(cs, L"POST", L"TAR_EXTRACT", pathUtf8.c_str(), object, bodyHash);
    headers += L"Content-Type: application/x-tar\r\n";
    headers += L"Content-Length: " + std::to_wstring(totalTarSize) + L"\r\n";
    if (!ConfigurePhpRequest(h.request) || headers.empty() ||
        !WinHttpSendRequest(h.request, headers.c_str(), (DWORD)-1L, WINHTTP_NO_REQUEST_DATA,
                            0, WINHTTP_IGNORE_REQUEST_TOTAL_LENGTH, 0)) return SFTP_FAILED;
    LARGE_INTEGER beginning{};
    if (!SetFilePointerEx(spool.get(), beginning, nullptr, FILE_BEGIN)) return SFTP_READFAILED;
    std::array<uint8_t, 65536> sendBuffer{};
    int64_t left = totalTarSize;
    while (left > 0) {
        DWORD read = 0, written = 0;
        const DWORD want = static_cast<DWORD>((std::min)(left, int64_t(sendBuffer.size())));
        if (!ReadFile(spool.get(), sendBuffer.data(), want, &read, nullptr) || !read) return SFTP_READFAILED;
        if (!WinHttpWriteData(h.request, sendBuffer.data(), read, &written) || written != read) return SFTP_WRITEFAILED;
        left -= read;
    }

    // Receive response
    if (!WinHttpReceiveResponse(h.request, nullptr))
        return SFTP_FAILED;
    DWORD code = 0;
    if (!QueryStatus(h.request, &code) || !IsHttpSuccess(code)) {
        PHP_LOG("TAR_EXTRACT HTTP status=%lu", (unsigned long)code);
        return SFTP_WRITEFAILED;
    }

    UpdatePercentBar(cs, 100, nullptr, remoteDirW);
    PHP_LOG("TAR_EXTRACT upload done files=%d", filesDone);
    return SFTP_OK;
}

int PhpShellExecuteCommand(pConnectSettings cs,
                           const char* command,
                           std::string& outText,
                           std::string* outCwdAbs,
                           const std::string* inCwdAbs)
{
    outText.clear();
    if (outCwdAbs)
        outCwdAbs->clear();
    if (!cs || !command || !command[0])
        return SFTP_FAILED;

    std::wstring query = L"op=SHELL_EXEC&cwd=";
    if (inCwdAbs && !inCwdAbs->empty())
        query += UrlEncodeUtf8(*inCwdAbs);
    else
        query += L".";
    query += L"&cmd=";
    query += UrlEncodeUtf8(command);

    DWORD code = 0;
    std::string body;
    int rc = SendSimpleRequest(cs, L"POST", L"SHELL_EXEC", query, nullptr, 0, &code, &body);
    if (rc != SFTP_OK)
        return rc;
    if (!IsHttpSuccess(code)) {
        std::string err;
        if (ExtractErrorMessage(body, &err) && !err.empty())
            outText = err;
        else
            outText = body.empty() ? "SHELL_EXEC failed." : body;
        return SFTP_FAILED;
    }

    std::string stdoutB64;
    std::string stderrB64;
    std::string cwdAbs;
    std::string cwdRel;
    int exitCode = 0;
    ExtractJsonStringField(body, "stdout_b64", &stdoutB64);
    ExtractJsonStringField(body, "stderr_b64", &stderrB64);
    ExtractJsonStringField(body, "cwd_abs", &cwdAbs);
    ExtractJsonStringField(body, "cwd", &cwdRel);
    ExtractJsonIntField(body, "exit_code", &exitCode);
    if (outCwdAbs) {
        if (!cwdAbs.empty())
            *outCwdAbs = cwdAbs;
        else
            *outCwdAbs = cwdRel;
    }

    const std::string stdoutText = Base64DecodeString(stdoutB64);
    const std::string stderrText = Base64DecodeString(stderrB64);
    outText = stdoutText;
    if (!stderrText.empty()) {
        if (!outText.empty() && outText.back() != '\n')
            outText.push_back('\n');
        outText += stderrText;
    }
    return (exitCode == 0) ? SFTP_OK : SFTP_FAILED;
}
