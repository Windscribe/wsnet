#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include "scapix_object.h"
#include "WSNetCancelableCallback.h"

namespace wsnet {

enum class UpdateChannel { kRelease = 0, kBeta, kGuineaPig, kInternal };
// kNotSent is BridgeAPI's only: the request never went to the node and nothing failed. It was replaced by a later one
// before it could go, or bridge requests are suppressed by advanced parameters (WSNetBridgeAPI.h says which requests).
// Nothing to retry; the node keeps whatever the last request that reached it left.
enum class ApiRetCode { kSuccess = 0, kNetworkError, kNoNetworkConnection, kIncorrectJson, kFailoverFailed, kNoToken, kBridgeApiError, kNotSent };
typedef ApiRetCode ServerApiRetCode; // for backward compatibility
typedef std::function<void(ApiRetCode apiRetCode, const std::string &jsonData)> WSNetRequestFinishedCallback;
// Fired once when the parallel backup-domain (failover) search starts. It is a plain
// status signal so the client can show e.g. "searching for backup domains". It carries no
// arguments: the search probes domains in parallel and stops at the first working one, so
// a meaningful "N of M" progress cannot be reported.
typedef std::function<void()> WSNetTryingBackupEndpointCallback;

class WSNetServerAPI : public scapix_object<WSNetServerAPI>
{
public:
    virtual ~WSNetServerAPI() {}

    // Set parameters allowing overriding domains (for example, api-php8.windscribe.com, assets-php8.windscribe.com)
    // If the corresponding parameter is empty, the override is not used for the corresponding query type
    // The default behavior - all values are empty
    virtual void setApiResolutionsSettings(const std::string &apiRoot, const std::string &assetsRoot) = 0;

    virtual void setIgnoreSslErrors(bool bIgnore) = 0;

    // resets the failover state to the initial state
    // useful when you need to force reset from a client
    virtual void resetFailover() = 0;

    // Registers a callback fired once when the parallel backup-domain search starts (the
    // fast path with the primary/persisted domain failed and the library begins probing
    // the backup domains). It is a plain status signal so the client can show e.g.
    // "searching for backup domains"; the num/count arguments are unused (always 0)
    // because the parallel probe stops at the first working domain and has no meaningful
    // "N of M" progress.
    virtual std::shared_ptr<WSNetCancelableCallback> setTryingBackupEndpointCallback(WSNetTryingBackupEndpointCallback tryingBackupEndpointCallback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> login(const std::string &username, const std::string &password, const std::string &code2fa,
                                                           const std::string &secureToken, const std::string &captchaSolution, const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY,
                                                           WSNetRequestFinishedCallback callback) = 0;
    // appleId or gpDeviceId (ios or android) device ID, set them empty if they are not required
    // invRev - inventory revision number (long) received in getServers, pass 0 for latest.
    // backup - -1: omit parameter, 0: request primary IPs, 1: request backup/failover IPs
    virtual std::shared_ptr<WSNetCancelableCallback> session(const std::string &authHash, const std::string &appleId,
                                                             const std::string &gpDeviceId, std::int64_t invRev, std::int32_t backup, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> claimVoucherCode(const std::string &authHash, const std::string &voucherCode, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> deleteSession(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    // DEPRECATED: Use getLocations() instead. All calls related to assets domain will be removed in future.
    virtual std::shared_ptr<WSNetCancelableCallback> serverLocations(const std::string &language, const std::string &revision,
                                                                     bool isPro, const std::vector<std::string> &alcList,
                                                                     WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> getLocations(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;
    // backup - -1: omit parameter, 0: request primary IPs, 1: request backup/failover IPs
    virtual std::shared_ptr<WSNetCancelableCallback> getServers(const std::string &authHash, std::int32_t backup, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> serverCredentials(const std::string &authHash, bool isOpenVpnProtocol, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> serverConfigs(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> portMap(const std::string &authHash, std::uint32_t version, const std::vector<std::string> &forceProtocols, WSNetRequestFinishedCallback callback) = 0;

    // set isDesktop = true for Desktop clients, or set isDesktop = false for Mobile clients
    virtual std::shared_ptr<WSNetCancelableCallback> recordInstall(bool isDesktop, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> addEmail(const std::string &authHash, const std::string &email, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> confirmEmail(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    // Required: username, password
    // Optionals: referringUsername, email
    // installer: self-reported install source package (e.g. com.android.vending from
    // getInstallSourceInfo on Android). All platforms should set this on a best-effort
    // basis; pass whatever the platform reports, empty included — an empty value is
    // normalized to the "none" sentinel so the param is always present on the request
    // (absent installer means a legacy client server-side).
    virtual std::shared_ptr<WSNetCancelableCallback> signup(const std::string &username, const std::string &password,
                                                            const std::string &referringUsername, const std::string &email,
                                                            const std::string &voucherCode, const std::string &secureToken,
                                                            const std::string &captchaSolution, const std::vector<float> &captchaTrailX,
                                                            const std::vector<float> &captchaTrailY, const std::string &attestationToken,
                                                            const std::string &installer,
                                                            WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> webSession(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> checkUpdate(UpdateChannel updateChannel,
                                                                 const std::string &appVersion, const std::string &appBuild,
                                                                 const std::string &osVersion, const std::string &osBuild,
                                                                 WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> debugLog(const std::string &username, const std::string &strLog, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> staticIps(const std::string &authHash, std::uint32_t version, WSNetRequestFinishedCallback callback) = 0;

    // pcpid parameter is optional and can be empty string
    virtual std::shared_ptr<WSNetCancelableCallback> notifications(const std::string &authHash, const std::string &pcpid, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> getRobertFilters(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> setRobertFilter(const std::string &authHash, const std::string &id,  std::int32_t status, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> syncRobert(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> wgConfigsInit(const std::string &authHash, const std::string &clientPublicKey,
                                                                   bool deleteOldestKey, WSNetRequestFinishedCallback callback) = 0;
    // wgTtl - optional string parameter, for example "3600"
    // this is a wait time before server will discard returned interface address if no handshake is made
    // this helps with device sleep/Idle events where network connectivity be restricted to conserve battery periodically
    virtual std::shared_ptr<WSNetCancelableCallback> wgConfigsConnect(const std::string &authHash, const std::string &clientPublicKey,
                                                                   const std::string &hostname, const std::string &deviceId, const std::string &wgTtl,
                                                                   WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> wgConfigsPskRekey(const std::string &authHash, const std::string &clientPublicKey,
                                                                       WSNetRequestFinishedCallback callback) = 0;

    // returns your IP address, uses a failover mechanism, so it can work in restricted networks when a VPN is disconnected
    virtual std::shared_ptr<WSNetCancelableCallback> myIP(WSNetRequestFinishedCallback callback) = 0;
    // POST /IpLookup: where a public IP is, from the API's geolocation data. data: {status (complete, partial, rate_limited,
    // invalid_request), ip, location: {country_code, country_name, region_code, region_name, city, latitude, longitude,
    // accuracy_radius_km}, network}. A 5xx answer completes with kNetworkError.
    virtual std::shared_ptr<WSNetCancelableCallback> ipLookup(const std::string &ip, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> mobileBillingPlans(const std::string &authHash, const std::string &mobilePlanType, const std::string &promo, int version, WSNetRequestFinishedCallback callback) = 0;


    virtual std::shared_ptr<WSNetCancelableCallback> sendPayment(const std::string &authHash, const std::string &appleID, const std::string &appleData, const std::string &appleSIG,
                                                                  WSNetRequestFinishedCallback callback) = 0;

    // Required: purchaseToken
    // Optionals: gpPackageName, gpProductId, type, amazonUserId
    virtual std::shared_ptr<WSNetCancelableCallback> verifyPayment(const std::string &authHash,
                                                                   const std::string &purchaseToken, const std::string &gpPackageName,
                                                                   const std::string &gpProductId, const std::string &type,
                                                                   const std::string &amazonUserId,
                                                                   WSNetRequestFinishedCallback callback) = 0;


    virtual std::shared_ptr<WSNetCancelableCallback> postBillingCpid(const std::string &authHash, const std::string &payCpid, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> getXpressLoginCode(WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> verifyXpressLoginCode(const std::string &xpressCode, const std::string &sig, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> sendSupportTicket(const std::string &supportEmail, const std::string &supportName,
                                                                       const std::string &supportSubject, const std::string &supportMessage,
                                                                       const std::string &supportCategory,
                                                                       const std::string &type,
                                                                       const std::string &channel,
                                                                       WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> regToken(WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> signupUsingToken(const std::string &token, const std::string &attestationToken,
                                                                      const std::string &installer,
                                                                      WSNetRequestFinishedCallback callback) = 0;

    // claimAccount - optional integer but passed as a string. If the string is empty, the parameter is ignored
    virtual std::shared_ptr<WSNetCancelableCallback> claimAccount(const std::string &authHash, const std::string &username, const std::string &password,
                                                                  const std::string &email, const std::string &voucherCode, const std::string &claimAccount,
                                                                  WSNetRequestFinishedCallback callback) = 0;


    virtual std::shared_ptr<WSNetCancelableCallback> shakeData(const std::string &authHash,
                                                                             WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> recordShakeForDataScore(const std::string &authHash,
                                                                             const std::string &score, const std::string &signature,
                                                                             WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> verifyTvLoginCode(const std::string &authHash, const std::string &xpressCode,
                                                                       WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> cancelAccount(const std::string &authHash, const std::string &password,
                                                                       const std::string &ssoToken,
                                                                       WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> sso(const std::string &provider, const std::string &token,
                                                         const std::string &attestationToken, const std::string &installer,
                                                         WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> authTokenLogin(const std::string &username, bool useAsciiCaptcha, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> authTokenSignup(const std::string &username, bool useAsciiCaptcha, WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> passwordRecovery(const std::string &email, WSNetRequestFinishedCallback callback) = 0;

    virtual std::shared_ptr<WSNetCancelableCallback> amneziawgUnblockParams(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    // GET /HydraProfiles returns an eligible public profile for the requested datacenter.
    virtual std::shared_ptr<WSNetCancelableCallback> managedHydraProfile(const std::string &authHash, int datacenterId, WSNetRequestFinishedCallback callback) = 0;

    // GET /ResidentialData: the account's residential data balance and the countries it can be routed through.
    // data: {enabled, bytes_left, bytes_used, countries: [{tag, country_code}], price_per_gb, min_gb, max_gb}. The tags
    // (such as "RESI_US") are what BridgeAPI::setRedirects takes; the apps name the countries themselves.
    virtual std::shared_ptr<WSNetCancelableCallback> residentialData(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;

    // Generate a random username/password for use in the signup flow
    virtual std::shared_ptr<WSNetCancelableCallback> generateRandomUsername(WSNetRequestFinishedCallback callback) = 0;
    virtual std::shared_ptr<WSNetCancelableCallback> generateRandomPassword(WSNetRequestFinishedCallback callback) = 0;

    // Passkeys (WebAuthn). The platform's passkey API produces the credential as a JSON string
    // (PublicKeyCredential.toJSON() in a browser, the registration/authentication response JSON on Android and
    // Apple platforms); credentialJson is that string, sent as it is in the passkey_credential_json field. The
    // library does not parse or change it. challengeId is the challenge_id from the options call the credential
    // answers. A request that sends a credential is never resent: after kNetworkError its challenge may be spent.

    // POST /Passkeys/login_options: the request options for signing in with a passkey.
    // data: {challenge_id, options: {challenge, rpId, timeout, userVerification, allowCredentials}}.
    virtual std::shared_ptr<WSNetCancelableCallback> passkeyLoginOptions(WSNetRequestFinishedCallback callback) = 0;
    // POST /Passkeys/register_options: the creation options for signing up with a passkey.
    // username - optional, empty for an account without a username.
    // data: {challenge_id, username, options: {...}}.
    virtual std::shared_ptr<WSNetCancelableCallback> passkeyRegisterOptions(const std::string &username, WSNetRequestFinishedCallback callback) = 0;
    // POST /Session with a passkey assertion in place of username, password and 2FA code. The answer is the same
    // as login()'s. The secure token and captcha parameters are the same as in login().
    virtual std::shared_ptr<WSNetCancelableCallback> loginWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                                                      const std::string &secureToken, const std::string &captchaSolution,
                                                                      const std::vector<float> &captchaTrailX, const std::vector<float> &captchaTrailY,
                                                                      WSNetRequestFinishedCallback callback) = 0;
    // POST /Users with a passkey registration in place of username and password. The answer is the same as
    // signup()'s, and the other parameters are the same as in signup() (installer included).
    virtual std::shared_ptr<WSNetCancelableCallback> signupWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                                                       const std::string &referringUsername, const std::string &email,
                                                                       const std::string &voucherCode, const std::string &secureToken,
                                                                       const std::string &captchaSolution, const std::vector<float> &captchaTrailX,
                                                                       const std::vector<float> &captchaTrailY, const std::string &attestationToken,
                                                                       const std::string &installer,
                                                                       WSNetRequestFinishedCallback callback) = 0;
    // GET /Passkeys: the account's passkeys.
    // data: {passkeys: [{id, name, created_at, last_used_at}], passwordless, hashed_account}.
    virtual std::shared_ptr<WSNetCancelableCallback> passkeys(const std::string &authHash, WSNetRequestFinishedCallback callback) = 0;
    // POST /Passkeys/add_options: the creation options for adding a passkey to the account.
    // currentPassword - proof that the user is present, which the API always requires here (error 605 without it):
    // the account's password, or for a passwordless account the reauth_token from passkeyReauth().
    virtual std::shared_ptr<WSNetCancelableCallback> passkeyAddOptions(const std::string &authHash, const std::string &currentPassword,
                                                                       WSNetRequestFinishedCallback callback) = 0;
    // POST /Passkeys: adds the passkey created from passkeyAddOptions() to the account.
    // name - optional display name of the passkey.
    virtual std::shared_ptr<WSNetCancelableCallback> addPasskey(const std::string &authHash, const std::string &credentialJson,
                                                                const std::string &challengeId, const std::string &name,
                                                                WSNetRequestFinishedCallback callback) = 0;
    // DELETE /Passkeys/<passkeyId>. passkeyId is an id from passkeys(), decimal digits only. Any other value is
    // not sent, since it would address a different endpoint, and the callback gets kIncorrectJson with empty data.
    virtual std::shared_ptr<WSNetCancelableCallback> deletePasskey(const std::string &authHash, const std::string &passkeyId,
                                                                   WSNetRequestFinishedCallback callback) = 0;
    // POST /Passkeys/reauth: confirms the signed-in user with a passkey assertion. data: {reauth_token}.
    virtual std::shared_ptr<WSNetCancelableCallback> passkeyReauth(const std::string &authHash, const std::string &credentialJson,
                                                                   const std::string &challengeId, WSNetRequestFinishedCallback callback) = 0;
};

} // namespace wsnet
