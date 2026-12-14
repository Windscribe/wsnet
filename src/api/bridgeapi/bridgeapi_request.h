#pragma once

#include <functional>
#include <map>
#include <vector>
#include "../baserequest.h"

namespace wsnet {

class BridgeAPIRequest : public BaseRequest
{
public:
    explicit BridgeAPIRequest(HttpMethod requestType, SubdomainType subDomainType, const std::string &name,
                                    std::map<std::string, std::string> extraParams, const std::string &sessionToken,
                                    RequestFinishedCallback callback);
    virtual ~BridgeAPIRequest() {};

    virtual std::string url(const std::string &domain) const override;
    virtual std::string postData() const override;
    virtual void handle(const std::string &arr) override;

    void setSessionToken(const std::string &token);
    std::string sessionToken() const;

    // Headers sent besides the session token, such as a body's content type.
    void addHttpHeader(const std::string &header) { httpHeaders_.push_back(header); }
    const std::vector<std::string> &httpHeaders() const { return httpHeaders_; }

    // How many times it has been sent: one the node rate-limits (429) is sent again, up to a limit.
    int attempts() const { return attempts_; }
    void addAttempt() { ++attempts_; }

    // Called on the BridgeAPI thread each time the request leaves the queue for the node, so a caller can tell the
    // wait for the token and the rate limit from the node's own answer time.
    void setSentCallback(std::function<void()> callback) { sentCallback_ = std::move(callback); }
    void notifySent() const
    {
        if (sentCallback_) {
            sentCallback_();
        }
    }

protected:
    virtual std::string hostname(const std::string &domain, SubdomainType subdomain) const override;

    const int kRequestTimeoutMs = 5000;

    std::string sessionToken_;
    std::vector<std::string> httpHeaders_;
    int attempts_ = 0;
    std::function<void()> sentCallback_;
};

} // namespace wsnet
