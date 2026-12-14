#include "serverapi.h"
#include <spdlog/spdlog.h>
#include "serverapi_impl.h"
#include "serverapi_requestsfactory.h"
#include "settings.h"

namespace wsnet {

ServerAPI::ServerAPI(boost::asio::io_context &io_context, WSNetHttpNetworkManager *httpNetworkManager, IFailoverContainer *failoverContainer,
                     PersistentSettings &persistentSettings, WSNetAdvancedParameters *advancedParameters, std::shared_ptr<ConnectState> connectState) :
    io_context_(io_context),
    persistentSettings_(persistentSettings),
    advancedParameters_(advancedParameters),
    connectState_(connectState)
{
    impl_ = std::make_unique<ServerAPI_impl>(io_context, httpNetworkManager, failoverContainer, persistentSettings_, advancedParameters, connectState);
    subscriberId_ = connectState_->subscribeConnectedToVpnState(std::bind(&ServerAPI::onVPNConnectStateChanged, this, std::placeholders::_1));
}

ServerAPI::~ServerAPI()
{
    connectState_->unsubscribeConnectedToVpnState(subscriberId_);
}

void ServerAPI::setApiResolutionsSettings(const std::string &apiRoot, const std::string &assetsRoot)
{
    boost::asio::post(io_context_, [this, apiRoot, assetsRoot] {
        impl_->setApiResolutionsSettings(apiRoot, assetsRoot);
    });
}

void ServerAPI::setIgnoreSslErrors(bool bIgnore)
{
    boost::asio::post(io_context_, [this, bIgnore] {
        impl_->setIgnoreSslErrors(bIgnore);
    });
}

void ServerAPI::resetFailover()
{
    boost::asio::post(io_context_, [this] {
        impl_->resetFailover();
    });
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::setTryingBackupEndpointCallback(WSNetTryingBackupEndpointCallback tryingBackupEndpointCallback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetTryingBackupEndpointCallback>>(tryingBackupEndpointCallback);
    boost::asio::post(io_context_, [this, cancelableCallback] {
        impl_->setTryingBackupEndpointCallback(cancelableCallback);
    });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::login(const std::string &username, const std::string &password, const std::string &code2fa,
                                                          const std::string &secureToken, const std::string &captchaSolution,
                                                          const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::login(username, password, code2fa, Settings::instance().sessionTypeId(), secureToken, captchaSolution, captchaTrailX, captchaTrailY, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::session(const std::string &authHash, const std::string &appleId, const std::string &gpDeviceId, std::int64_t invRev, std::int32_t backup, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::session(authHash, appleId, gpDeviceId, invRev, backup, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::claimVoucherCode(const std::string &authHash, const std::string &voucherCode, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::claimVoucherCode(authHash, voucherCode, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::deleteSession(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::deleteSession(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::serverLocations(const std::string &language, const std::string &revision, bool isPro, const std::vector<std::string> &alcList, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::serverLocations(persistentSettings_, language, revision, isPro, alcList,
                                                             connectState_, advancedParameters_, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::getLocations(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::getLocations(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::getServers(const std::string &authHash, std::int32_t backup, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::getServers(authHash, backup, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::serverCredentials(const std::string &authHash, bool isOpenVpnProtocol, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::serverCredentials(authHash, isOpenVpnProtocol, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::serverConfigs(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::serverConfigs(authHash, Settings::instance().openVpnVersion(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::portMap(const std::string &authHash, std::uint32_t version, const std::vector<std::string> &forceProtocols, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::portMap(authHash, version, forceProtocols, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::recordInstall(bool isDesktop, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::recordInstall(isDesktop, Settings::instance().basePlatform(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::addEmail(const std::string &authHash, const std::string &email, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::addEmail(authHash, email, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::confirmEmail(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::confirmEmail(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::signup(const std::string &username, const std::string &password, const std::string &referringUsername,
                                                           const std::string &email, const std::string &voucherCode,
                                                           const std::string &secureToken, const std::string &captchaSolution,
                                                           const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY,
                                                           const std::string &attestationToken, const std::string &installer, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::signup(username, password, referringUsername, email, Settings::instance().sessionTypeId(), voucherCode, secureToken, captchaSolution, captchaTrailX, captchaTrailY, attestationToken, installer, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::webSession(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::webSession(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::checkUpdate(UpdateChannel updateChannel, const std::string &appVersion, const std::string &appBuild,
                                                                const std::string &osVersion, const std::string &osBuild, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::checkUpdate(updateChannel, appVersion, appBuild, osVersion, osBuild, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::debugLog(const std::string &username, const std::string &strLog, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::debugLog(username, strLog, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::staticIps(const std::string &authHash, std::uint32_t version, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::staticIps(authHash, version, Settings::instance().basePlatform(), Settings::instance().deviceId(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::notifications(const std::string &authHash, const std::string &pcpid, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::notifications(authHash, pcpid, Settings::instance().language(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::getRobertFilters(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::getRobertFilters(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::setRobertFilter(const std::string &authHash, const std::string &id, std::int32_t status, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::setRobertFilter(authHash, id, status, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::syncRobert(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::syncRobert(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::wgConfigsInit(const std::string &authHash, const std::string &clientPublicKey, bool deleteOldestKey, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::wgConfigsInit(authHash, clientPublicKey, deleteOldestKey, Settings::instance().deviceId(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::wgConfigsConnect(const std::string &authHash, const std::string &clientPublicKey, const std::string &hostname, const std::string &deviceId, const std::string &wgTtl, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::wgConfigsConnect(authHash, clientPublicKey, hostname, deviceId, wgTtl, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::wgConfigsPskRekey(const std::string &authHash, const std::string &clientPublicKey, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::wgConfigsPskRekey(authHash, clientPublicKey, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::myIP(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::myIP(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::ipLookup(const std::string &ip, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::ipLookup(ip, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::mobileBillingPlans(const std::string &authHash, const std::string &mobilePlanType, const std::string &promo, int version, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::mobileBillingPlans(authHash, mobilePlanType, promo, version, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::sendPayment(const std::string &authHash, const std::string &appleID, const std::string &appleData, const std::string &appleSIG, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::sendPayment(authHash, appleID, appleData, appleSIG, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::verifyPayment(const std::string &authHash, const std::string &purchaseToken, const std::string &gpPackageName, const std::string &gpProductId, const std::string &type, const std::string &amazonUserId, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::verifyPayment(authHash, purchaseToken, gpPackageName, gpProductId, type, amazonUserId, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::postBillingCpid(const std::string &authHash, const std::string &payCpid, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::postBillingCpid(authHash, payCpid, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::getXpressLoginCode(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::getXpressLoginCode(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::verifyXpressLoginCode(const std::string &xpressCode, const std::string &sig, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::verifyXpressLoginCode(xpressCode, sig, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::sendSupportTicket(const std::string &supportEmail, const std::string &supportName,
                                                                      const std::string &supportSubject, const std::string &supportMessage,
                                                                      const std::string &supportCategory, const std::string &type, const std::string &channel, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::sendSupportTicket(supportEmail, supportName, supportSubject, supportMessage, supportCategory, type, channel, Settings::instance().basePlatform(), cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::regToken(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::regToken(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::signupUsingToken(const std::string &token, const std::string &attestationToken, const std::string &installer, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::signupUsingToken(token, attestationToken, installer, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::claimAccount(const std::string &authHash, const std::string &username, const std::string &password, const std::string &email, const std::string &voucherCode, const std::string &claimAccount, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::claimAccount(authHash, username, password, email, voucherCode, claimAccount, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::shakeData(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::shakeData(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::recordShakeForDataScore(const std::string &authHash, const std::string &score, const std::string &signature, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::recordShakeForDataScore(authHash, Settings::instance().basePlatform(), score, signature, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::verifyTvLoginCode(const std::string &authHash, const std::string &xpressCode, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::verifyTvLoginCode(authHash, xpressCode, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::cancelAccount(const std::string &authHash, const std::string &password, const std::string &ssoToken, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::cancelAccount(authHash, password, ssoToken, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}
std::shared_ptr<WSNetCancelableCallback> ServerAPI::sso(const std::string &provider, const std::string &token, const std::string &attestationToken, const std::string &installer, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::sso(provider, token, attestationToken, installer, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}
std::shared_ptr<WSNetCancelableCallback> ServerAPI::authTokenLogin(const std::string &username, bool useAsciiCaptcha, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::authTokenLogin(username, useAsciiCaptcha, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}
std::shared_ptr<WSNetCancelableCallback> ServerAPI::authTokenSignup(const std::string &username, bool useAsciiCaptcha, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::authTokenSignup(username, useAsciiCaptcha, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passwordRecovery(const std::string &email, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passwordRecovery(email, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::amneziawgUnblockParams(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::amneziawgUnblockParams(authHash, Settings::instance().amneziaWGVersion(), advancedParameters_, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::managedHydraProfile(const std::string &authHash, int datacenterId, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::managedHydraProfile(authHash, datacenterId, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::residentialData(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::residentialData(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::generateRandomUsername(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::generateRandomUsername(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::generateRandomPassword(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::generateRandomPassword(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passkeyLoginOptions(WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passkeyLoginOptions(cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passkeyRegisterOptions(const std::string &username, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passkeyRegisterOptions(username, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::loginWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                                                     const std::string &secureToken, const std::string &captchaSolution,
                                                                     const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::loginWithPasskey(credentialJson, challengeId, Settings::instance().sessionTypeId(), secureToken, captchaSolution, captchaTrailX, captchaTrailY, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::signupWithPasskey(const std::string &credentialJson, const std::string &challengeId, const std::string &referringUsername,
                                                                      const std::string &email, const std::string &voucherCode, const std::string &secureToken, const std::string &captchaSolution,
                                                                      const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY, const std::string &attestationToken,
                                                                      const std::string &installer, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::signupWithPasskey(credentialJson, challengeId, referringUsername, email, Settings::instance().sessionTypeId(), voucherCode, secureToken, captchaSolution, captchaTrailX, captchaTrailY, attestationToken, installer, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passkeys(const std::string &authHash, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passkeys(authHash, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passkeyAddOptions(const std::string &authHash, const std::string &currentPassword, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passkeyAddOptions(authHash, currentPassword, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::addPasskey(const std::string &authHash, const std::string &credentialJson, const std::string &challengeId,
                                                               const std::string &name, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::addPasskey(authHash, credentialJson, challengeId, name, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::deletePasskey(const std::string &authHash, const std::string &passkeyId, WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::deletePasskey(authHash, passkeyId, cancelableCallback);
    if (!request) {
        // Not a passkey id, so there is no request to send. The callback is still owed, on the same thread as any other.
        boost::asio::post(io_context_, [cancelableCallback] { cancelableCallback->call(ApiRetCode::kIncorrectJson, std::string()); });
        return cancelableCallback;
    }
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

std::shared_ptr<WSNetCancelableCallback> ServerAPI::passkeyReauth(const std::string &authHash, const std::string &credentialJson, const std::string &challengeId,
                                                                  WSNetRequestFinishedCallback callback)
{
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetRequestFinishedCallback>>(callback);
    BaseRequest *request = serverapi_requests_factory::passkeyReauth(authHash, credentialJson, challengeId, cancelableCallback);
    boost::asio::post(io_context_, [this, request] { impl_->executeRequest(std::unique_ptr<BaseRequest>(request)); });
    return cancelableCallback;
}

void ServerAPI::onVPNConnectStateChanged(bool isConnected)
{
    boost::asio::post(io_context_, [this, isConnected] {
        impl_->setIsConnectedToVpnState(isConnected);
    });
}

} // namespace wsnet
