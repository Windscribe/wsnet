#pragma once

#include <string>
#include <vector>
#include "bridgeapi_request.h"

namespace wsnet {

// A request to the node's layer 7 redirect endpoints (/v1/redirect/map and /v1/redirect/tags). Unlike the IP
// requests, its body is a nested JSON document, and the node answers with no body at all (setting the map: 200,
// clearing it: 204) or with a JSON array (the tags), so an empty answer is a success and any JSON is accepted.
class BridgeRedirectRequest : public BridgeAPIRequest
{
public:
    // jsonBody is sent as it is, with "Content-Type: application/json"; empty sends no body.
    explicit BridgeRedirectRequest(HttpMethod requestType, const std::string &name, const std::string &jsonBody, RequestFinishedCallback callback);
    virtual ~BridgeRedirectRequest() {};

    std::string postData() const override;
    void handle(const std::string &arr) override;

    // False when the arguments could not make a request the node would take; such a request is never sent.
    bool isValid() const { return isValid_; }
    void setInvalid() { isValid_ = false; }

    // Setting or clearing the map, as opposed to reading the tags. Only the latest of these is worth sending.
    bool isMapChange() const { return requestType_ != HttpMethod::kGet; }

private:
    std::string jsonBody_;
    bool isValid_ = true;
};

} // namespace wsnet
