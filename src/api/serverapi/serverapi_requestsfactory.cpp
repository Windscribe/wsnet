#include "serverapi_requestsfactory.h"
#include "setrobertfilter_request.h"
#include "serverlocations_request.h"
#include "utils/utils.h"
#include "utils/urlquery_utils.h"
#include <cpp-base64/base64.h>
#include <cpp-base64/base64.cpp>
#include <rapidjson/document.h>
#include <rapidjson/writer.h>
#include <rapidjson/stringbuffer.h>

namespace wsnet {

namespace {

// Empty-valued params are dropped from requests, but the server needs the
// installer param present on every signup: absent means a legacy client
// that predates attestation. Normalize empty to the "none" sentinel so
// clients do not have to manage that contract themselves.
std::string normalizedInstaller(const std::string &installer)
{
    return installer.empty() ? "none" : installer;
}

} // namespace

BaseRequest *serverapi_requests_factory::login(const std::string &username, const std::string &password, const std::string &code2fa,
                                               const std::string &sessionTypeId, const std::string &secureToken, const std::string &captchaSolution,
                                               const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["username"] = username;
    extraParams["password"] = password;
    extraParams["2fa_code"] = code2fa;
    extraParams["session_type_id"] = sessionTypeId;
    auto captchaParams = urlquery_utils::buildCaptchaParams(secureToken, captchaSolution, captchaTrailX, captchaTrailY);
    extraParams.insert(captchaParams.begin(), captchaParams.end());
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Session", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::session(const std::string &authHash, const std::string &appleId,
                                       const std::string &gpDeviceId, std::int64_t invRev, std::int32_t backup, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["apple_id"] = appleId;
    extraParams["gp_device_id"] = gpDeviceId;
    if (invRev != 0) {
        extraParams["inv_rev"] = std::to_string(invRev);
    }
    if (backup == 0) {
        extraParams["backup"] = "0";
    } else if (backup == 1) {
        extraParams["backup"] = "1";
    }
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Session", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::claimVoucherCode(const std::string &authHash, const std::string &voucherCode, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["voucher_code"] = voucherCode;
    auto request = new BaseRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::deleteSession(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kDelete, SubdomainType::kApi, RequestPriority::kNormal, "Session", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::serverLocations(PersistentSettings &persistentSettings, const std::string &language, const std::string &revision, bool isPro, const std::vector<std::string> &alcList,
                                               std::shared_ptr<ConnectState> connectState, WSNetAdvancedParameters *advancedParameters, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    // generate alc parameter
    std::string alcField = utils::join(alcList, ",");
    if (!alcField.empty())
        extraParams["alc"] = alcField;

    std::string strIsPro = isPro ? "1" : "0";
    return new ServerLocationsRequest(RequestPriority::kNormal, "/serverlist/mob-v2/" + strIsPro + "/" + revision, extraParams, persistentSettings,
                                      connectState, advancedParameters, callback);
}

BaseRequest *serverapi_requests_factory::getLocations(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Inventory/locations", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::getServers(const std::string &authHash, std::int32_t backup, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    if (backup == 0) {
        extraParams["backup"] = "0";
    } else if (backup == 1) {
        extraParams["backup"] = "1";
    }
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Inventory/servers", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::myIP(RequestFinishedCallback callback)
{
    return new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "MyIp", std::map<std::string, std::string>(), callback);
}

BaseRequest *serverapi_requests_factory::ipLookup(const std::string &ip, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["ip"] = ip;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "IpLookup", extraParams, callback);
    request->setContentTypeHeader("Content-type: application/x-www-form-urlencoded");
    return request;
}

BaseRequest *serverapi_requests_factory::serverCredentials(const std::string &authHash, bool isOpenVpnProtocol, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["type"] = isOpenVpnProtocol ? "openvpn" : "ikev2";
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "ServerCredentials", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::serverConfigs(const std::string &authHash, const std::string &ovpnVersion, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["ovpn_version"] = ovpnVersion;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "ServerConfigs", extraParams, callback);
    request->setIgnoreJsonParse();
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::portMap(const std::string &authHash, std::uint32_t version, const std::vector<std::string> &forceProtocols, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["version"] = std::to_string(version);
    for (int i = 0; i < forceProtocols.size(); ++i) {
        std::string fp = "force_protocols[" + std::to_string(i) + "]";
        extraParams[fp] = forceProtocols[i];
    }
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "PortMap", extraParams, callback);
    request->setContentTypeHeader("Content-type: application/x-www-form-urlencoded");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::recordInstall(bool isDesktop, const std::string &platform, RequestFinishedCallback callback)
{
    std::string name;
    if (isDesktop)
        name = "RecordInstall/app/" + platform;
    else
        name = "RecordInstall/mobile/" + platform;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, name, std::map<std::string, std::string>(), callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::confirmEmail(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["resend_confirmation"] = "1";
    auto request = new BaseRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::addEmail(const std::string &authHash, const std::string &email, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["email"] = email;
    extraParams["email_forced"] = "1";
    auto request = new BaseRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::signup(const std::string &username, const std::string &password, const std::string &referringUsername, const std::string &email,
                                                const std::string &sessionTypeId, const std::string &voucherCode, const std::string &secureToken, const std::string &captchaSolution,
                                                const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY,
                                                const std::string &attestationToken, const std::string &installer, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["session_type_id"] = sessionTypeId;
    extraParams["username"] = username;
    extraParams["password"] = password;
    extraParams["referring_username"] = referringUsername;
    extraParams["email"] = email;
    extraParams["voucher_code"] = voucherCode;
    extraParams["attestation_token"] = attestationToken;
    extraParams["installer"] = normalizedInstaller(installer);
    auto captchaParams = urlquery_utils::buildCaptchaParams(secureToken, captchaSolution, captchaTrailX, captchaTrailY);
    extraParams.insert(captchaParams.begin(), captchaParams.end());
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::webSession(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["temp_session"] = "1";
    extraParams["session_type_id"] = "1";
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "WebSession", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::checkUpdate(UpdateChannel updateChannel, const std::string &appVersion, const std::string &appBuild,
                                           const std::string &osVersion, const std::string &osBuild, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["version"] = appVersion;
    extraParams["build"] = appBuild;

    if (updateChannel == UpdateChannel::kBeta)
        extraParams["beta"] = "1";
    else if (updateChannel == UpdateChannel::kGuineaPig)
        extraParams["beta"] = "2";
    else if (updateChannel == UpdateChannel::kInternal)
        extraParams["beta"] = "3";

    extraParams["os_version"] = osVersion;
    extraParams["os_build"] = osBuild;

    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "CheckUpdate", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::debugLog(const std::string &username, const std::string &strLog, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["logfile"] = base64_encode(strLog);
    extraParams["username"] = username;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Report/applog", extraParams, callback);
    request->setContentTypeHeader("Content-type: application/x-www-form-urlencoded");
    return request;
}

BaseRequest *serverapi_requests_factory::staticIps(const std::string &authHash, std::uint32_t version, const std::string &platform, const std::string &deviceId, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["version"] = std::to_string(version);
    extraParams["os"] = platform;
    extraParams["device_id"] = deviceId;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "StaticIps", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::notifications(const std::string &authHash, const std::string &pcpid, const std::string &language, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["pcpid"] = pcpid;
    extraParams["lang"] = language;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Notifications", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::getRobertFilters(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Robert/filters", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::setRobertFilter(const std::string &authHash, const std::string &id, std::int32_t status, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    rapidjson::Document doc;
    doc.SetObject();
    auto &alloc = doc.GetAllocator();
    doc.AddMember("filter", rapidjson::Value(id.c_str(), alloc), alloc);
    doc.AddMember("status", status, alloc);
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound): false positive in rapidjson dtoa on the numeric-member serialization path
    doc.Accept(writer);
    std::string json = buffer.GetString();
    auto request = new SetRobertFilterRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "Robert/filter", extraParams, json, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::syncRobert(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Robert/syncrobert", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::wgConfigsInit(const std::string &authHash, const std::string &clientPublicKey, bool deleteOldestKey, const std::string &deviceId, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["wg_pubkey"] = clientPublicKey;
    extraParams["device_id"] = deviceId;
    if (deleteOldestKey)
        extraParams["force_init"] = "1";

    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kHigh, "WgConfigs/init", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::wgConfigsConnect(const std::string &authHash, const std::string &clientPublicKey, const std::string &hostname, const std::string &deviceId, const std::string &wgTtl, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["wg_pubkey"] = clientPublicKey;
    extraParams["hostname"] = hostname;
    extraParams["device_id"] = deviceId;
    extraParams["wg_ttl"] = wgTtl;

    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kHigh, "WgConfigs/connect", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::wgConfigsPskRekey(const std::string &authHash, const std::string &clientPublicKey, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["wg_pubkey"] = clientPublicKey;

    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kHigh, "WgConfigs/psk-rekey", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::mobileBillingPlans(const std::string &authHash, const std::string &mobilePlanType, const std::string &promo, int version, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["mobile_plan_type"] = mobilePlanType;
    extraParams["promo_code"] = promo;
    extraParams["version"] = std::to_string(version);
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "MobileBillingPlans", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::verifyPayment(const std::string &authHash, const std::string &purchaseToken, const std::string &gpPackageName, const std::string &gpProductId, const std::string &type, const std::string &amazonUserId, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["purchase_token"] = purchaseToken;
    extraParams["gp_package_name"] = gpPackageName;
    extraParams["gp_product_id"] = gpProductId;
    extraParams["type"] = type;
    extraParams["amazon_user_id"] = amazonUserId;

    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "AndroidIPN", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::postBillingCpid(const std::string &authHash, const std::string &payCpid, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["pay_cpid"] = payCpid;

    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "BillingCpid", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::getXpressLoginCode(RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "XpressLogin", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::verifyXpressLoginCode(const std::string &xpressCode, const std::string &sig, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["session_type_id"] = "3";
    extraParams["xpress_code"] = xpressCode;
    extraParams["sig"] = sig;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "XpressLogin", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::sendSupportTicket(const std::string &supportEmail, const std::string &supportName, const std::string &supportSubject, const std::string &supportMessage,
                                                 const std::string &supportCategory, const std::string &type, const std::string &channel, const std::string &platform, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["support_email"] = supportEmail;
    extraParams["support_name"] = supportName;
    extraParams["support_subject"] = supportSubject;
    extraParams["support_message"] = supportMessage;
    extraParams["support_category"] = supportCategory;
    extraParams["issue_metadata[type]"] = type;
    extraParams["issue_metadata[channel]"] = channel;
    extraParams["issue_metadata[platform]"] = platform;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "SupportTicket", extraParams, callback);
    request->setContentTypeHeader("Content-type: application/x-www-form-urlencoded");
    return request;
}

BaseRequest *serverapi_requests_factory::regToken(RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "RegToken", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::signupUsingToken(const std::string &token, const std::string &attestationToken, const std::string &installer, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["token"] = token;
    extraParams["attestation_token"] = attestationToken;
    extraParams["installer"] = normalizedInstaller(installer);
    extraParams["session_type_id"] = "4";
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::claimAccount(const std::string &authHash, const std::string &username, const std::string &password, const std::string &email, const std::string &voucherCode, const std::string &claimAccount, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["username"] = username;
    extraParams["password"] = password;
    extraParams["email"] = email;
    extraParams["voucher_code"] = voucherCode;
    extraParams["claim_account"] = claimAccount;
    auto request = new BaseRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::sendPayment(const std::string &authHash, const std::string &appleID, const std::string &appleData, const std::string &appleSIG, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["apple_id"] = appleID;
    extraParams["apple_data"] = appleData;
    extraParams["apple_sig"] = appleSIG;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "AppleIPN", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::recordShakeForDataScore(const std::string &authHash, const std::string &platform, const std::string &score, const std::string &signature, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["platform"] = platform;
    extraParams["score"] = score;
    extraParams["sig"] = signature;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "ShakeData", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::shakeData(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "ShakeData", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::verifyTvLoginCode(const std::string &authHash, const std::string &xpressCode, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["xpress_code"] = xpressCode;
    auto request = new BaseRequest(HttpMethod::kPut, SubdomainType::kApi, RequestPriority::kNormal, "XpressLogin", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::cancelAccount(const std::string &authHash, const std::string &password, const std::string &ssoToken, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["password"] = password;
    extraParams["token"] = ssoToken;
    extraParams["type"] = "account";
    extraParams["message"] = "iOS inapp deletetion";
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Cancel", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    request->setBearerToken(authHash);
    return request;
}
BaseRequest *serverapi_requests_factory::sso(const std::string& provider, const std::string& token, const std::string &attestationToken, const std::string &installer, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["token"] = token;
    extraParams["attestation_token"] = attestationToken;
    extraParams["installer"] = normalizedInstaller(installer);
    std::string path = "Sso/" + provider;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, path, extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}
BaseRequest *serverapi_requests_factory::authTokenLogin(const std::string &username, bool useAsciiCaptcha, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["username"] = username;
    if (useAsciiCaptcha) {
        extraParams["captcha_type"] = "ascii";
    }
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "AuthToken/login", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}
BaseRequest *serverapi_requests_factory::authTokenSignup(const std::string &username, bool useAsciiCaptcha, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["username"] = username;
    if (useAsciiCaptcha) {
        extraParams["captcha_type"] = "ascii";
    }
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "AuthToken/signup", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::passwordRecovery(const std::string &email, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["email"] = email;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "PasswordRecovery", extraParams, callback);
    request->setContentTypeHeader("Content-type: text/html; charset=utf-8");
    return request;
}

BaseRequest *serverapi_requests_factory::amneziawgUnblockParams(const std::string &authHash, const std::string &amneziawgVersion, WSNetAdvancedParameters *advancedParameters, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["amneziawg_version"] = amneziawgVersion;
    if (!advancedParameters->countryOverrideValue().empty()) {
        // We always send this if it is available.  The AdvancedParameters::isIgnoreCountryOverride doesn't apply here, as we need to send the
        // country override to the server to receive Amnezia unblock params specfic to that country.
        extraParams["country_override"] = advancedParameters->countryOverrideValue();
    }

    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "UnblockParams/amneziawg", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::managedHydraProfile(const std::string &authHash, int datacenterId, RequestFinishedCallback callback)
{
    const std::map<std::string, std::string> extraParams = {{"datacenter_id", std::to_string(datacenterId)}};
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "HydraProfiles", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::residentialData(const std::string &authHash, RequestFinishedCallback callback)
{
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "ResidentialData", std::map<std::string, std::string>(), callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::generateRandomUsername(RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "CredGenerator/username", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::generateRandomPassword(RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "CredGenerator/password", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::passkeyLoginOptions(RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys/login_options", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::passkeyRegisterOptions(const std::string &username, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["username"] = username;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys/register_options", extraParams, callback);
    return request;
}

BaseRequest *serverapi_requests_factory::loginWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                                          const std::string &sessionTypeId, const std::string &secureToken, const std::string &captchaSolution,
                                                          const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["passkey_credential_json"] = credentialJson;
    extraParams["passkey_challenge_id"] = challengeId;
    extraParams["session_type_id"] = sessionTypeId;
    auto captchaParams = urlquery_utils::buildCaptchaParams(secureToken, captchaSolution, captchaTrailX, captchaTrailY);
    extraParams.insert(captchaParams.begin(), captchaParams.end());
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Session", extraParams, callback);
    request->setNotResendable();
    return request;
}

BaseRequest *serverapi_requests_factory::signupWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                                           const std::string &referringUsername, const std::string &email,
                                                           const std::string &sessionTypeId, const std::string &voucherCode,
                                                           const std::string &secureToken, const std::string &captchaSolution,
                                                           const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY,
                                                           const std::string &attestationToken, const std::string &installer, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["session_type_id"] = sessionTypeId;
    extraParams["passkey_credential_json"] = credentialJson;
    extraParams["passkey_challenge_id"] = challengeId;
    extraParams["referring_username"] = referringUsername;
    extraParams["email"] = email;
    extraParams["voucher_code"] = voucherCode;
    extraParams["attestation_token"] = attestationToken;
    extraParams["installer"] = normalizedInstaller(installer);
    auto captchaParams = urlquery_utils::buildCaptchaParams(secureToken, captchaSolution, captchaTrailX, captchaTrailY);
    extraParams.insert(captchaParams.begin(), captchaParams.end());
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Users", extraParams, callback);
    request->setNotResendable();
    return request;
}

BaseRequest *serverapi_requests_factory::passkeys(const std::string &authHash, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kGet, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::passkeyAddOptions(const std::string &authHash, const std::string &currentPassword, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["current_password"] = currentPassword;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys/add_options", extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::addPasskey(const std::string &authHash, const std::string &credentialJson, const std::string &challengeId,
                                                    const std::string &name, RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["passkey_credential_json"] = credentialJson;
    extraParams["passkey_challenge_id"] = challengeId;
    extraParams["passkey_name"] = name;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys", extraParams, callback);
    request->setBearerToken(authHash);
    request->setNotResendable();
    return request;
}

BaseRequest *serverapi_requests_factory::deletePasskey(const std::string &authHash, const std::string &passkeyId, RequestFinishedCallback callback)
{
    // The id goes into the path as it is, so anything but digits could address another endpoint
    // ("../Session" is the session's own DELETE) or add query parameters.
    if (passkeyId.empty() || passkeyId.find_first_not_of("0123456789") != std::string::npos)
        return nullptr;
    std::map<std::string, std::string> extraParams;
    auto request = new BaseRequest(HttpMethod::kDelete, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys/" + passkeyId, extraParams, callback);
    request->setBearerToken(authHash);
    return request;
}

BaseRequest *serverapi_requests_factory::passkeyReauth(const std::string &authHash, const std::string &credentialJson, const std::string &challengeId,
                                                       RequestFinishedCallback callback)
{
    std::map<std::string, std::string> extraParams;
    extraParams["passkey_credential_json"] = credentialJson;
    extraParams["passkey_challenge_id"] = challengeId;
    auto request = new BaseRequest(HttpMethod::kPost, SubdomainType::kApi, RequestPriority::kNormal, "Passkeys/reauth", extraParams, callback);
    request->setBearerToken(authHash);
    request->setNotResendable();
    return request;
}

} // namespace wsnet
