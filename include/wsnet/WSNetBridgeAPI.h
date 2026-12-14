#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "scapix_object.h"
#include "WSNetCancelableCallback.h"
#include "WSNetServerAPI.h"

namespace wsnet {

using WSNetApiAvailableCallback = std::function<void(bool isAvailable)>;

class WSNetBridgeAPI : public scapix_object<WSNetBridgeAPI>
{
public:
    virtual ~WSNetBridgeAPI() {}

    virtual void setConnectedState(bool isConnected) = 0;
    virtual void setIgnoreSslErrors(bool bIgnore) = 0;
    virtual bool hasSessionToken() const = 0;
    virtual void setApiAvailableCallback(WSNetApiAvailableCallback callback) = 0;
    // Identity of the node the tunnel is on, which is what a bridge session token is scoped to:
    // the token lives in that node's own store, keyed by the tunnel source IP, and no other node
    // will honour it. A hostname cannot stand in for this -- every node in a datacenter can answer
    // to one protocol-level hostname. Any id that is not positive means "no API node" (a custom
    // config), which caches nothing.
    virtual void setCurrentNodeId(std::int32_t nodeId) = 0;

    // The node rate-limits every request below to one every two seconds per tunnel, with a burst of one (the token
    // request it issues on connect is exempt). So they wait for the connection's session token and go out one at a
    // time, each at least 2.1 s after the previous one was sent; one the node turns away anyway (429) is sent again,
    // up to three sends. Waiting requests go by kind -- the pin, then the IP checks, then the IP rotation, then the
    // redirect requests -- and in order within a kind, so what the connect flow and the tunnel test wait for is not
    // held behind the redirects. With bridge requests suppressed by advanced parameters, none is sent: the redirect
    // requests complete with kNotSent, the others with kSuccess and an empty body.
    //
    // A rotation made without a connection fails at once with kNoNetworkConnection.
    virtual std::shared_ptr<WSNetCancelableCallback> rotateIp(WSNetRequestFinishedCallback callback) = 0;
    // The tunnel's own view of the exit addresses, as {"ipv4":"...","ipv6":"..."} with an
    // unavailable family omitted. While a session token refresh is in flight the request waits for
    // it and is signed with the refreshed token. A missing token comes back as kNoToken; a token the
    // node no longer honours (403) and an assignment it cannot report (503) as kBridgeApiError. Either
    // way the caller falls back to another source instead of reconnecting just to learn an IP. A request
    // that never reached the node comes back as kNetworkError and is worth retrying. kSuccess is
    // not by itself an answer: a bridge request suppressed by advanced parameters is completed
    // locally with an empty body, so the address has to come from the payload or not at all.
    virtual std::shared_ptr<WSNetCancelableCallback> checkIp(WSNetRequestFinishedCallback callback) = 0;
    // Waits for the connection and its token. Only the latest pin waits: one made while another is still waiting
    // replaces it, and the replaced one completes with kNotSent.
    virtual std::shared_ptr<WSNetCancelableCallback> pinIp(const std::string &ip, WSNetRequestFinishedCallback callback) = 0;

    // Layer 7 redirects (residential data): which sites leave the node through which redirect tag, such as
    // "RESI_US". The node keeps them per connection, so the app sends them again after every connect.
    //
    // setRedirects sends POST /v1/redirect/map. allTag sends all the tunnel's web traffic through one tag (empty: not
    // set). domains[i] goes through tags[i]; a domain is a bare name and covers its subdomains. At least one of the two
    // must be given, and the two lists must be the same length; otherwise the request is not sent and completes with
    // kBridgeApiError. clearRedirects sends DELETE /v1/redirect/map. redirectTags sends GET /v1/redirect/tags, and its
    // payload is the node's JSON array of {"tag","country","city"}.
    //
    // Like pinIp, these wait for the connection and its session token, and fail with kNoNetworkConnection if the
    // tunnel goes down first, or kNoToken if the node will not issue a token. The latest set or clear wins: one made
    // while another is still waiting replaces it, and the replaced one completes with kNotSent, so only what was asked
    // last reaches the node. A request already on its way is not replaced. Any 2xx answer is kSuccess, with or
    // without a body (setting answers 200 with no body, clearing 204). Any other answer is kBridgeApiError -- for a
    // set, the node keeps the map it had (it refuses the whole map when it does not know one tag) -- and a request
    // that never reached the node kNetworkError. kSuccess always means the node answered: with bridge requests
    // suppressed these complete with kNotSent.
    virtual std::shared_ptr<WSNetCancelableCallback> setRedirects(const std::string &allTag, const std::vector<std::string> &domains,
                                                                  const std::vector<std::string> &tags, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> clearRedirects(WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> redirectTags(WSNetRequestFinishedCallback callback) = 0;
};

} // namespace wsnet
