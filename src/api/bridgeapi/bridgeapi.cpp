#include "bridgeapi.h"

#include <spdlog/spdlog.h>

#include "bridgeapi_impl.h"
#include "bridgeapi_request.h"
#include "bridgeapi_requestsfactory.h"
#include "settings.h"

namespace wsnet {

BridgeAPI::BridgeAPI(boost::asio::io_context &io_context, WSNetHttpNetworkManager *httpNetworkManager, PersistentSettings &persistentSettings, WSNetAdvancedParameters *advancedParameters, std::shared_ptr<ConnectState> connectState) :
    io_context_(io_context),
    persistentSettings_(persistentSettings),
    advancedParameters_(advancedParameters),
    connectState_(connectState)
{
    impl_ = std::make_unique<BridgeAPI_impl>(httpNetworkManager, persistentSettings_, advancedParameters, connectState);
    // Requests to the node keep their distance from the previous one with a timer on this io_context. A timer still
    // pending when the io_context stops is dropped with it; the impl also guards against outliving it.
    impl_->setScheduler([this](std::chrono::milliseconds delay, std::function<void()> fn) {
        auto timer = std::make_shared<boost::asio::steady_timer>(io_context_, delay);
        timer->async_wait([timer, fn = std::move(fn)](const boost::system::error_code &ec) {
            if (!ec) {
                fn();
            }
        });
    });
    subscriberId_ = connectState_->subscribeConnectedToVpnState(std::bind(&BridgeAPI::onVPNConnectStateChanged, this, std::placeholders::_1));
}

BridgeAPI::~BridgeAPI()
{
    connectState_->unsubscribeConnectedToVpnState(subscriberId_);
    impl_.reset();
}

void BridgeAPI::setConnectedState(bool isConnected)
{
    boost::asio::post(io_context_, [this, isConnected] {
        impl_->setConnectedState(isConnected);
    });
}

void BridgeAPI::setIgnoreSslErrors(bool bIgnore)
{
    boost::asio::post(io_context_, [this, bIgnore] {
        impl_->setIgnoreSslErrors(bIgnore);
    });
}

bool BridgeAPI::hasSessionToken() const
{
    return impl_->hasSessionToken();
}

void BridgeAPI::setApiAvailableCallback(WSNetApiAvailableCallback callback)
{
    boost::asio::post(io_context_, [this, callback] {
        impl_->setApiAvailableCallback(callback);
    });
}

void BridgeAPI::setCurrentNodeId(std::int32_t nodeId)
{
    boost::asio::post(io_context_, [this, nodeId] {
        impl_->setCurrentNodeId(nodeId);
    });
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::pinIp(const std::string &ip, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = bridgeapi_requests_factory::pinIp("", ip, cancelableCallback);
    // This request does not return any data
    request->setIgnoreJsonParse();
    // Session token is applied on the BridgeAPI io_context thread.
    boost::asio::post(io_context_, [this, request] { impl_->pinIp(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::rotateIp(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = bridgeapi_requests_factory::rotateIp("", cancelableCallback);
    // This request does not return any data
    request->setIgnoreJsonParse();
    // Session token is applied on the BridgeAPI io_context thread.
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::checkIp(WSNetRequestFinishedCallback callback)
{
    return checkIp(callback, nullptr);
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::checkIp(WSNetRequestFinishedCallback callback, std::function<void()> sentCallback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = bridgeapi_requests_factory::checkIp("", cancelableCallback);
    static_cast<BridgeAPIRequest *>(request)->setSentCallback(std::move(sentCallback));
    boost::asio::post(io_context_, [this, request] { impl_->checkIp(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::setRedirects(const std::string &allTag, const std::vector<std::string> &domains,
                                                                 const std::vector<std::string> &tags, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    return postRedirectRequest(bridgeapi_requests_factory::setRedirects(allTag, domains, tags, cancelableCallback), cancelableCallback);
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::clearRedirects(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    return postRedirectRequest(bridgeapi_requests_factory::clearRedirects(cancelableCallback), cancelableCallback);
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::redirectTags(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    return postRedirectRequest(bridgeapi_requests_factory::redirectTags(cancelableCallback), cancelableCallback);
}

std::shared_ptr<WSNetCancelableCallback> BridgeAPI::postRedirectRequest(BaseRequest *request, std::shared_ptr<WSNetCancelableCallback> callback)
{
    // Session token is applied on the BridgeAPI io_context thread.
    boost::asio::post(io_context_, [this, request] { impl_->redirect(std::unique_ptr<BaseRequest>(request)); });
    return callback;
}

void BridgeAPI::onVPNConnectStateChanged(bool isConnected)
{
    boost::asio::post(io_context_, [this, isConnected] {
        impl_->setConnectedState(isConnected);
    });
}

} // namespace wsnet
