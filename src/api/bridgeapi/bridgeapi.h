#pragma once

#include "WSNetBridgeAPI.h"
#include <boost/asio.hpp>
#include "WSNetHttpNetworkManager.h"
#include "WSNetAdvancedParameters.h"
#include "utils/persistentsettings.h"
#include "connectstate.h"

namespace wsnet {

class BaseRequest;
class BridgeAPI_impl;

class BridgeAPI : public WSNetBridgeAPI
{
public:
    explicit BridgeAPI(boost::asio::io_context &io_context, WSNetHttpNetworkManager *httpNetworkManager, PersistentSettings &persistentSettings, WSNetAdvancedParameters *advancedParameters, std::shared_ptr<ConnectState> connectState);
    virtual ~BridgeAPI();

    void setConnectedState(bool isConnected) override;
    void setIgnoreSslErrors(bool bIgnore) override;
    bool hasSessionToken() const override;
    void setApiAvailableCallback(WSNetApiAvailableCallback callback) override;
    void setCurrentNodeId(std::int32_t nodeId) override;

    std::shared_ptr<WSNetCancelableCallback> pinIp(const std::string &ip, WSNetRequestFinishedCallback callback) override;
    std::shared_ptr<WSNetCancelableCallback> rotateIp(WSNetRequestFinishedCallback callback) override;
    std::shared_ptr<WSNetCancelableCallback> checkIp(WSNetRequestFinishedCallback callback) override;
    // checkIp() for the tunnel test, which also hears when the request leaves the queue for the node: the wait for the
    // token and the rate limit before that says nothing about the tunnel. sentCallback runs on the io_context thread.
    std::shared_ptr<WSNetCancelableCallback> checkIp(WSNetRequestFinishedCallback callback, std::function<void()> sentCallback);
    std::shared_ptr<WSNetCancelableCallback> setRedirects(const std::string &allTag, const std::vector<std::string> &domains,
                                                          const std::vector<std::string> &tags, WSNetRequestFinishedCallback callback) override;
    std::shared_ptr<WSNetCancelableCallback> clearRedirects(WSNetRequestFinishedCallback callback) override;
    std::shared_ptr<WSNetCancelableCallback> redirectTags(WSNetRequestFinishedCallback callback) override;

private:
    std::unique_ptr<BridgeAPI_impl> impl_;
    boost::asio::io_context &io_context_;
    PersistentSettings &persistentSettings_;
    WSNetAdvancedParameters *advancedParameters_;
    std::shared_ptr<ConnectState> connectState_;
    std::uint32_t subscriberId_;

    void onVPNConnectStateChanged(bool isConnected);
    std::shared_ptr<WSNetCancelableCallback> postRedirectRequest(BaseRequest *request, std::shared_ptr<WSNetCancelableCallback> callback);
};

} // namespace wsnet
