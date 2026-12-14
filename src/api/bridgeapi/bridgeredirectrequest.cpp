#include "bridgeredirectrequest.h"
#include <rapidjson/document.h>
#include "utils/wsnet_logger.h"

namespace wsnet {

BridgeRedirectRequest::BridgeRedirectRequest(HttpMethod requestType, const std::string &name, const std::string &jsonBody, RequestFinishedCallback callback) :
    BridgeAPIRequest(requestType, SubdomainType::kBridgeAPI, name, std::map<std::string, std::string>(), "", callback),
    jsonBody_(jsonBody)
{
    if (!jsonBody_.empty()) {
        addHttpHeader("Content-Type: application/json");
    }
}

std::string BridgeRedirectRequest::postData() const
{
    return jsonBody_;
}

void BridgeRedirectRequest::handle(const std::string &arr)
{
    json_ = arr;
    if (arr.empty()) {
        return;
    }

    rapidjson::Document doc;
    doc.Parse(arr.c_str());
    if (doc.HasParseError() || !(doc.IsObject() || doc.IsArray())) {
        g_logger->info("BridgeRedirectRequest: an incorrect json response to {}", name());
        setRetCode(ApiRetCode::kIncorrectJson);
    }
}

} // namespace wsnet
