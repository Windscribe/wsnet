#pragma once
#include <string>
#include <vector>
#include "../baserequest.h"
#include "bridgeapi_request.h"

namespace wsnet {

namespace bridgeapi_requests_factory
{
    BaseRequest *pinIp(const std::string &sessionToken, const std::string &ip, RequestFinishedCallback callback);
    BaseRequest *rotateIp(const std::string &sessionToken, RequestFinishedCallback callback);
    BaseRequest *checkIp(const std::string &sessionToken, RequestFinishedCallback callback);
    BaseRequest *fetchToken(const std::string &sessionToken, RequestFinishedCallback callback);
    // POST v1/redirect/map with {"all": allTag, "map": {domains[i]: tags[i]}}, each part only when given. With
    // neither, or lists of different lengths, the request is marked invalid and never sent.
    BaseRequest *setRedirects(const std::string &allTag, const std::vector<std::string> &domains,
                              const std::vector<std::string> &tags, RequestFinishedCallback callback);
    BaseRequest *clearRedirects(RequestFinishedCallback callback);
    BaseRequest *redirectTags(RequestFinishedCallback callback);
}

} // namespace wsnet
