#pragma once

#include "WSNetBridgeAPI.h"
#include <mutex>
#include <queue>
#include <map>
#include <optional>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <vector>
#include "WSNetHttpNetworkManager.h"
#include "WSNetAdvancedParameters.h"
#include "../baserequest.h"
#include "bridgeapi_request.h"
#include "connectstate.h"
#include "utils/cancelablecallback.h"
#include "utils/persistentsettings.h"

namespace wsnet {

class BridgeAPI_impl
{
public:
    explicit BridgeAPI_impl(WSNetHttpNetworkManager *httpNetworkManager, PersistentSettings &persistentSettings, WSNetAdvancedParameters *advancedParameters, std::shared_ptr<ConnectState> connectState);
    virtual ~BridgeAPI_impl();

    void setConnectedState(bool isConnected);
    void setIgnoreSslErrors(bool bIgnore);

    std::optional<std::pair<std::string, std::int64_t>> sessionToken() const;
    bool hasSessionToken() const;
    void setApiAvailableCallback(WSNetApiAvailableCallback callback);
    void setCurrentNodeId(std::int32_t nodeId);

    // Every request but the token's goes through one queue, because the node rate-limits them together: 0.5 per
    // second per tunnel, with a burst of one (bridge rate_limit; /v1/token is exempt). They wait for the connection and
    // its token, then go one at a time, each at least kMinRequestInterval after the previous one was sent. Waiting
    // requests go by kind, in the order of QueuedKind, and in order within a kind. One the node turns away anyway (429)
    // goes back to the head of its kind, up to kMaxAttempts sends.
    //
    // The IP rotation, or any request other than those below. Without a connection it fails at once.
    void executeRequest(std::unique_ptr<BaseRequest> request);
    // Only the latest pin waits: a newer one replaces it, and the replaced one completes with kNotSent.
    void pinIp(std::unique_ptr<BaseRequest> request);
    // Waits out a token refresh in flight, then runs with the refreshed token. With no refresh in
    // flight and no token it fails at once, so a missing token fails fast instead of holding the caller.
    void checkIp(std::unique_ptr<BaseRequest> request);
    // The layer 7 redirect requests. They wait like the pin, and only the latest set or clear waits: a newer one
    // replaces it, and the replaced one completes with kNotSent. One already on its way is not replaced.
    void redirect(std::unique_ptr<BaseRequest> request);

    // Runs fn after delay on the BridgeAPI thread. Tests supply their own, to run it when they choose.
    using Scheduler = std::function<void(std::chrono::milliseconds delay, std::function<void()> fn)>;
    using Clock = std::function<std::chrono::steady_clock::time_point()>;
    // Without a scheduler, a request that would have to wait for the interval is sent at once.
    void setScheduler(Scheduler scheduler, Clock clock = nullptr);

    // The node allows 0.5 requests per second per tunnel (bridge rate_limit), with a burst of one.
    static constexpr std::chrono::milliseconds kMinRequestInterval{2100};
    static constexpr int kMaxAttempts = 3;

private:
    WSNetHttpNetworkManager *httpNetworkManager_;
    WSNetAdvancedParameters *advancedParameters_;
    std::shared_ptr<ConnectState> connectState_;

    std::uint64_t curUniqueId_ = 0;     // for generate unique identifiers for HTTP-requests

    PersistentSettings &persistentSettings_;    // The BridgeAPISettings class is protected by mutex, so it's thread-safe

    bool bIgnoreSslErrors_ = false;
    bool isConnected_ = false;
    bool isFetchingToken_ = false;
    // Tokens kept across connections, keyed by node id (as a string -- the persisted form is a JSON
    // object). Only a node the API named gets an entry; a custom config has no node to key on, so it
    // never lands here. The one thing this buys is a client restart that finds the tunnel still up:
    // the node still holds the token it minted, and presenting anything else gets a 403.
    std::map<std::string, std::pair<std::string, std::int64_t>> sessionTokens_;
    std::int32_t currentNodeId_ = 0;
    // Token for the connection in flight, and the only thing requests are signed with. Seeded from
    // sessionTokens_ when the node is known; a custom config gets one too, it just never persists.
    std::optional<std::pair<std::string, std::int64_t>> currentToken_;
    // Mutations of sessionTokens_/currentNodeId_/currentToken_ happen only on the io_context thread;
    // this mutex guards against off-thread readers such as hasSessionToken().
    mutable std::mutex sessionTokenMutex_;
    // What the connect flow and the tunnel test wait for goes first; the redirects can wait.
    enum class QueuedKind { kPin, kCheckIp, kOther, kRedirect };
    struct QueuedRequest {
        std::unique_ptr<BaseRequest> request;
        QueuedKind kind;
        std::chrono::steady_clock::time_point queuedAt;
    };
    std::deque<QueuedRequest> queuedRequests_;
    WSNetApiAvailableCallback apiAvailableCallback_;

    // When the last request other than the token's went to the node; the next keeps its distance from it.
    std::optional<std::chrono::steady_clock::time_point> lastRequestSentAt_;
    // Set while a delayed pump of the queue is pending. Bumping pumpGeneration_ disowns it.
    bool isPumpScheduled_ = false;
    std::uint64_t pumpGeneration_ = 0;
    Scheduler scheduler_;
    Clock clock_;
    // A delayed pump may outlive this object; it checks this first.
    std::shared_ptr<char> lifetime_ = std::make_shared<char>();

    // Bumped on every connected/disconnected transition. A request carries the value it was sent
    // under, which is what makes a late answer recognisable as describing a tunnel that is gone --
    // the connected flag alone cannot: it reads true again the moment the next tunnel comes up.
    std::uint64_t connectionGeneration_ = 0;

    struct HttpRequestInfo {
        std::unique_ptr<BaseRequest> request;
        std::shared_ptr<WSNetCancelableCallback> asyncCallback_;
        std::uint64_t generation = 0;
        // The queue it came from; none for the token request.
        std::optional<QueuedKind> kind;
    };
    std::map<std::uint64_t, HttpRequestInfo> activeHttpRequests_;
    // The queued request on its way to the node, if any: the next waits for its answer, so a request sent again after
    // a 429 cannot be overtaken.
    std::optional<std::uint64_t> inFlightId_;
    // Drops a finished request, and lets the next queued request go if it was the one in flight.
    void eraseActiveRequest(std::map<std::uint64_t, HttpRequestInfo>::iterator it);

    void executeRequestImpl(std::unique_ptr<BaseRequest> request, std::optional<QueuedKind> kind = std::nullopt);
    // Sends a request taken off the queue, or completes it at once when it cannot be sent (offline, no token,
    // suppressed).
    void send(std::unique_ptr<BaseRequest> request, QueuedKind kind);
    void completeRequestAsNoop(std::unique_ptr<BaseRequest> request);
    void enqueue(std::unique_ptr<BaseRequest> request, QueuedKind kind, bool atFront = false);
    void pumpRequests();
    std::deque<QueuedRequest>::iterator nextQueuedRequest();
    static bool isLatestOnly(const BaseRequest *request, QueuedKind kind);
    void failQueuedRequests(ApiRetCode retCode);
    void completeQueuedRequestsAsNoop();
    std::chrono::steady_clock::time_point now() const;
    bool isTokenRequestSuppressed() const;
    void setErrorCodeAndEmitRequestFinished(BaseRequest *request, ApiRetCode retCode);

    void onHttpNetworkRequestFinished(std::uint64_t requestId, std::uint32_t elapsedMs, std::shared_ptr<WSNetRequestError> error, const std::string &data);
    // This callback function is necessary to cancel the request as quickly as possible if it was canceled on the calling side
    void onHttpNetworkRequestProgressCallback(std::uint64_t requestId, std::uint64_t bytesReceived, std::uint64_t bytesTotal);

    void clearSessionToken();
    void clearSessionTokenIfNodeless();
    void setSessionTokenExpiry();
    void setSessionTokenForCurrentNode(const std::string &token, std::int64_t expiry);
    void applySessionToken(std::unique_ptr<BaseRequest> &request) const;
    std::int32_t currentNodeId() const;
};

} // namespace wsnet
