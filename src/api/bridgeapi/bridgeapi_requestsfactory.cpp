#include "bridgeapi_requestsfactory.h"
#include "bridgeapi_request.h"
#include "bridgeredirectrequest.h"
#include "bridgetokenrequest.h"
#include "utils/utils.h"
#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

namespace wsnet {

BaseRequest *bridgeapi_requests_factory::pinIp(const std::string &sessionToken, const std::string &ip, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["ip"] = ip;

    auto request = new BridgeAPIRequest(HttpMethod::kPost, SubdomainType::kBridgeAPI, "v1/ip/pin", extraParams, sessionToken, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *bridgeapi_requests_factory::rotateIp(const std::string &sessionToken, RequestFinishedCallback callback)
{
    auto request = new BridgeAPIRequest(HttpMethod::kPost, SubdomainType::kBridgeAPI, "v1/ip/rotate", std::map<std::string, std::string>(), sessionToken, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *bridgeapi_requests_factory::checkIp(const std::string &sessionToken, RequestFinishedCallback callback)
{
    return new BridgeAPIRequest(HttpMethod::kGet, SubdomainType::kBridgeAPI, "v1/ip/check", std::map<std::string, std::string>(), sessionToken, callback);
}

BaseRequest *bridgeapi_requests_factory::fetchToken(const std::string &sessionToken, RequestFinishedCallback callback)
{
    return new BridgeTokenRequest(sessionToken, callback);
}

BaseRequest *bridgeapi_requests_factory::setRedirects(const std::string &allTag, const std::vector<std::string> &domains,
                                                     const std::vector<std::string> &tags, RequestFinishedCallback callback)
{
    const bool isValid = domains.size() == tags.size() && (!allTag.empty() || !domains.empty());

    rapidjson::Document doc;
    doc.SetObject();
    auto &allocator = doc.GetAllocator();
    if (!allTag.empty()) {
        doc.AddMember("all", rapidjson::Value(allTag.c_str(), allocator), allocator);
    }
    if (isValid && !domains.empty()) {
        rapidjson::Value map(rapidjson::kObjectType);
        for (size_t i = 0; i < domains.size(); ++i) {
            map.AddMember(rapidjson::Value(domains[i].c_str(), allocator), rapidjson::Value(tags[i].c_str(), allocator), allocator);
        }
        doc.AddMember("map", map, allocator);
    }
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    doc.Accept(writer);

    auto request = new BridgeRedirectRequest(HttpMethod::kPost, "v1/redirect/map", buffer.GetString(), callback);
    if (!isValid) {
        request->setInvalid();
    }
    return request;
}

BaseRequest *bridgeapi_requests_factory::clearRedirects(RequestFinishedCallback callback)
{
    return new BridgeRedirectRequest(HttpMethod::kDelete, "v1/redirect/map", "", callback);
}

BaseRequest *bridgeapi_requests_factory::redirectTags(RequestFinishedCallback callback)
{
    return new BridgeRedirectRequest(HttpMethod::kGet, "v1/redirect/tags", "", callback);
}

} // namespace wsnet
