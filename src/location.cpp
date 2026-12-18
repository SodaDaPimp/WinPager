// Windows.Devices.Geolocation.Geolocator through its raw WinRT ABI.
// The interfaces are declared here, so the same code builds with MinGW and
// Visual Studio (their WinRT headers spell the types differently). This is the
// location service Windows' own apps use; the older locationapi.h is retired.
#include "location.h"
#include "app.h"
#include <inspectable.h>
#include <roapi.h>
#include <winstring.h>
#include <mutex>
#include <thread>

namespace wp {
// A named namespace on purpose: in an anonymous one GCC decides nothing can
// implement these interfaces and turns every call into a pure-virtual trap.
namespace geo_abi {

struct TimeSpanAbi { INT64 duration; }; // 100 ns units

struct IRefDouble : IInspectable { // IReference<double>
    virtual HRESULT STDMETHODCALLTYPE get_Value(DOUBLE* v) = 0;
};

struct IGeocoordinateAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Latitude(DOUBLE* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Longitude(DOUBLE* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Altitude(IRefDouble** v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Accuracy(DOUBLE* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_AltitudeAccuracy(IRefDouble** v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Heading(IRefDouble** v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Speed(IRefDouble** v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Timestamp(INT64* v) = 0; // DateTime: 100 ns since 1601
};

struct IGeocoordinateWithPositionDataAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_PositionSource(INT32* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_SatelliteData(IInspectable** v) = 0;
};

struct IGeopositionAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Coordinate(IGeocoordinateAbi** v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_CivicAddress(IInspectable** v) = 0;
};

struct IAsyncGeopositionAbi : IInspectable { // IAsyncOperation<Geoposition>
    virtual HRESULT STDMETHODCALLTYPE put_Completed(IUnknown* handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Completed(IUnknown** handler) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetResults(IGeopositionAbi** result) = 0;
};

struct IAsyncInfoAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Id(UINT32* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Status(INT32* v) = 0; // 0 started, 1 completed, 2 canceled, 3 error
    virtual HRESULT STDMETHODCALLTYPE get_ErrorCode(HRESULT* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE Cancel() = 0;
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
};

struct IGeolocatorAbi : IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_DesiredAccuracy(INT32* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_DesiredAccuracy(INT32 v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_MovementThreshold(DOUBLE* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_MovementThreshold(DOUBLE v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_ReportInterval(UINT32* v) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_ReportInterval(UINT32 v) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_LocationStatus(INT32* v) = 0; // PositionStatus
    virtual HRESULT STDMETHODCALLTYPE GetGeopositionAsync(IAsyncGeopositionAbi** op) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetGeopositionAsyncWithAgeAndTimeout(TimeSpanAbi maxAge, TimeSpanAbi timeout,
                                                                           IAsyncGeopositionAbi** op) = 0;
};

} // namespace geo_abi

namespace {
using namespace geo_abi;

const IID kIidGeolocator = {0xa9c3bf62, 0x4524, 0x4989, {0x8a, 0xa9, 0xde, 0x01, 0x9d, 0x2e, 0x55, 0x1f}};
const IID kIidAsyncInfo = {0x00000036, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const IID kIidPositionData = {0x95e634be, 0xdbd6, 0x40ac, {0xb8, 0xf2, 0xa6, 0x5c, 0x03, 0x40, 0xd9, 0xa6}};

template <class T> struct Ptr {
    T* p = nullptr;
    Ptr() = default;
    Ptr(const Ptr&) = delete;
    Ptr& operator=(const Ptr&) = delete;
    ~Ptr() { if (p) p->Release(); }
    T* operator->() const { return p; }
    T** put() { return &p; }
    void** putv() { return reinterpret_cast<void**>(&p); }
    explicit operator bool() const { return p != nullptr; }
};

const char* kLocationOff =
    "Location is off for desktop apps. Turn on Settings > Privacy & security > Location, "
    "and 'Let desktop apps access your location'.";

std::mutex gLastMx;
GpsFix gLast;

const char* SourceName(INT32 s) {
    switch (s) {
    case 0: return "cellular";
    case 1: return "satellite";
    case 2: return "wifi";
    case 3: return "ip";
    case 5: return "default";
    case 6: return "obfuscated";
    default: return "unknown";
    }
}

bool Stop(const std::atomic<bool>* cancel) { return G().quitting || (cancel && cancel->load()); }

GpsFix Query(int timeoutMs, const std::atomic<bool>* cancel) {
    GpsFix f;
    Ptr<IInspectable> inst;
    HSTRING cls = nullptr;
    const wchar_t* name = L"Windows.Devices.Geolocation.Geolocator";
    HRESULT hr = WindowsCreateString(name, (UINT32)wcslen(name), &cls);
    if (SUCCEEDED(hr)) {
        hr = RoActivateInstance(cls, inst.put());
        WindowsDeleteString(cls);
    }
    Ptr<IGeolocatorAbi> loc;
    if (SUCCEEDED(hr)) hr = inst->QueryInterface(kIidGeolocator, loc.putv());
    if (FAILED(hr) || !loc) {
        f.error = Fmt("The Windows location service is not available (0x%08lX).", (unsigned long)hr);
        return f;
    }
    INT32 status = 0;
    if (SUCCEEDED(loc->get_LocationStatus(&status))) {
        if (status == 3) { f.error = kLocationOff; return f; }                       // Disabled
        if (status == 5) { f.error = "This version of Windows has no location service."; return f; } // NotAvailable
    }
    Ptr<IAsyncGeopositionAbi> op;
    TimeSpanAbi maxAge{5LL * 10000000};                       // a fix up to 5 s old is fine
    TimeSpanAbi wait{(INT64)std::max(1000, timeoutMs) * 10000};
    hr = loc->GetGeopositionAsyncWithAgeAndTimeout(maxAge, wait, op.put());
    Ptr<IAsyncInfoAbi> info;
    if (SUCCEEDED(hr) && op) hr = op->QueryInterface(kIidAsyncInfo, info.putv());
    if (FAILED(hr) || !info) {
        f.error = hr == E_ACCESSDENIED ? std::string(kLocationOff) : Fmt("Windows could not start a location request (0x%08lX).", (unsigned long)hr);
        return f;
    }
    uint64_t deadline = TickMs() + (uint64_t)std::max(1000, timeoutMs) + 500;
    INT32 st = 0;
    bool stopped = false, timedOut = false;
    for (;;) {
        if (FAILED(info->get_Status(&st)) || st != 0) break;
        if (Stop(cancel)) { stopped = true; break; }
        if (TickMs() > deadline) { timedOut = true; break; }
        Sleep(40);
    }
    if (stopped || timedOut) {
        info->Cancel();
        f.error = stopped ? "Stopped." : Fmt("No location fix within %d seconds.", std::max(1, timeoutMs / 1000));
        return f;
    }
    if (st == 3) {
        HRESULT err = S_OK;
        info->get_ErrorCode(&err);
        if (err == E_ACCESSDENIED) f.error = kLocationOff;
        else if (err == HRESULT_FROM_WIN32(ERROR_TIMEOUT) || err == HRESULT_FROM_WIN32(WAIT_TIMEOUT))
            f.error = Fmt("No location fix within %d seconds.", std::max(1, timeoutMs / 1000));
        else f.error = Fmt("Windows could not find this PC's location (0x%08lX).", (unsigned long)err);
        return f;
    }
    if (st != 1) {
        f.error = "The location request was cancelled.";
        return f;
    }
    Ptr<IGeopositionAbi> pos;
    Ptr<IGeocoordinateAbi> co;
    if (FAILED(op->GetResults(pos.put())) || !pos || FAILED(pos->get_Coordinate(co.put())) || !co) {
        f.error = "Windows returned a location without coordinates.";
        return f;
    }
    double lat = 0, lon = 0, acc = 0;
    if (FAILED(co->get_Latitude(&lat)) || FAILED(co->get_Longitude(&lon))) {
        f.error = "Windows returned a location without coordinates.";
        return f;
    }
    f.valid = true;
    f.lat = lat;
    f.lon = lon;
    if (SUCCEEDED(co->get_Accuracy(&acc))) f.accuracy = acc;
    {
        Ptr<IRefDouble> a;
        double v = 0;
        if (SUCCEEDED(co->get_Altitude(a.put())) && a && SUCCEEDED(a->get_Value(&v))) { f.hasAlt = true; f.alt = v; }
    }
    {
        Ptr<IRefDouble> a;
        double v = 0;
        if (SUCCEEDED(co->get_AltitudeAccuracy(a.put())) && a && SUCCEEDED(a->get_Value(&v))) f.altAccuracy = v;
    }
    INT64 ts = 0;
    if (SUCCEEDED(co->get_Timestamp(&ts)) && ts > 116444736000000000LL) f.time = (ts - 116444736000000000LL) / 10000000;
    else f.time = UnixNow();
    Ptr<IGeocoordinateWithPositionDataAbi> pd;
    INT32 src = 4;
    if (SUCCEEDED(co->QueryInterface(kIidPositionData, pd.putv())) && pd && SUCCEEDED(pd->get_PositionSource(&src)))
        f.source = SourceName(src);
    else f.source = "unknown";
    return f;
}

} // namespace

GpsFix GetLocation(int timeoutMs, const std::atomic<bool>* cancel) {
    GpsFix f;
    if (G().demo) { // a made-up fix (a public landmark), never this PC's real place
        f.valid = true;
        f.lat = 40.74844;
        f.lon = -73.98566;
        f.accuracy = 35;
        f.time = UnixNow();
        f.source = "wifi";
        std::lock_guard<std::mutex> lk(gLastMx);
        gLast = f;
        return f;
    }
    // Its own thread, so the WinRT apartment is always multithreaded whatever the caller uses.
    std::thread th([&] {
        HRESULT init = RoInitialize(RO_INIT_MULTITHREADED);
        if (FAILED(init) && init != RPC_E_CHANGED_MODE) {
            f.error = Fmt("Windows runtime did not start (0x%08lX).", (unsigned long)init);
            return;
        }
        f = Query(timeoutMs, cancel);
        if (SUCCEEDED(init)) RoUninitialize();
    });
    th.join();
    if (f.valid) {
        std::lock_guard<std::mutex> lk(gLastMx);
        gLast = f;
    }
    G().Log(f.valid ? Fmt("location: fix from %s, +/-%.0f m", f.source.c_str(), f.accuracy) : "location: " + f.error);
    return f;
}

GpsFix LastLocation() {
    std::lock_guard<std::mutex> lk(gLastMx);
    return gLast;
}

} // namespace wp
