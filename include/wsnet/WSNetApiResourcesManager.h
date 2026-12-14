#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include "scapix_object.h"
#include "WSNetCancelableCallback.h"
#include "WSNetServerAPI.h"
#include "WSNetServerLocations.h"

namespace wsnet {

enum class ApiResourcesManagerNotification {
    kLoginOk = 0,     // login/signup was successful and API resources (SessionStatus, Locations, ServerCredentials(both openvpn and ikev2), ServerConfigs, PortMap, StatisIPS) are ready for use
    kLoginFailed,     // login/signup failed, returns error code in LoginResult variable and error message in string
    kSessionUpdated,  // SessionStatus
    kSessionDeleted,
    kServerCredentialsUpdated,  // ServerCredentials(both openvpn and ikev2), ServerConfigs
    kLocationsUpdated,
    kStaticIpsUpdated,
    kNotificationsUpdated,
    kCheckUpdate,
    kLogoutFinished,
    kAuthTokenFinished,
    kAmneziawgUnblockParamsFinished,
    kAmneziawgConfigIdUpdated,
    kResidentialDataUpdated  // isResidentialDataAvailable(), residentialData()
};

enum class LoginResult {
    kSuccess = 0,
    kNoApiConnectivity,
    kNoConnectivity,
    kIncorrectJson,
    kBadUsername,
    kSslError,
    kBadCode2fa,
    kMissingCode2fa,
    kAccountDisabled,
    kSessionInvalid,
    kRateLimited,
    kInvalidSecurityToken,
    kSomeError
};

typedef std::function<void(ApiResourcesManagerNotification notification, LoginResult loginResult, const std::string &errorMessage)> WSNetApiResourcesManagerCallback;

// The class provides management of API resources such as SessionStatus, Locations, ServerCredentials,
// ServerConfigs, PortMap, StatisIPS, Notifications, CheckUpdate.
// Also stores the last received resources in a persistent storage.
// Also ensures that resources are updated according to the schedule and notifies the client of this via callback functions.
// When using this class in the client, you should not call the following functions from WSNetServerAPI:
// login, session, deleteSession, serverLocations, serverCredentials, serverConfigs, portMap, checkUpdate, staticIps, notifications.
class WSNetApiResourcesManager : public scapix_object<WSNetApiResourcesManager>
{
public:
    virtual ~WSNetApiResourcesManager() {}

    // callback function for notifications
    virtual std::shared_ptr<WSNetCancelableCallback> setCallback(WSNetApiResourcesManagerCallback callback) = 0;

    // Set an existing authHash. Made so that when updating from older versions of the program, where the hash is stored in other settings, the user does not need to log in again.
    virtual void setAuthHash(const std::string &authHash) = 0;

    // Is there all the API data in a persistent repository?
    // They can be from the last time the program was run or they can be fresh.
    // If they are present, the client is ready to work and switch to the connect screen.
    virtual bool isExist() const = 0;

    // login with saved session authHash, return false if no saved authHash, true otherwise.
    // Returns the result in the notifications kLoginOk/kLoginFailed
    virtual bool loginWithAuthHash() = 0;

    // authTokenLogin call, must be called before login API call. Required for two stage login + CAPTCHA
    virtual void authTokenLogin(const std::string &username, bool useAsciiCaptcha) = 0;

    // login with username/password
    // optionally send captcha data
    // Returns the result in the notifications kLoginOk/kLoginFailed
    virtual void login(const std::string &username, const std::string &password, const std::string &code2fa,
                       const std::string &secureToken,
                       const std::string &captchaSolution = std::string(),
                       const std::vector<float> &captchaTrailX = std::vector<float>(),
                       const std::vector<float> &captchaTrailY = std::vector<float>()) = 0;

    // does session deletion and deletes all saved data from persistent storage
    virtual void logout() = 0;


    // authTokenSignup call, must be called before signup API call. Required for two stage signup + CAPTCHA
    virtual void authTokenSignup(const std::string &username, bool useAsciiCaptcha) = 0;

    // signup with username/password and other optional parameters
    // optionally send captcha data
    // Returns the result in the notifications kSignupOk/kSignupFailed
    virtual void signup(const std::string &username, const std::string &password, const std::string &referringUsername,
                        const std::string &email, const std::string &voucherCode,
                        const std::string &secureToken,
                        const std::string &captchaSolution = std::string(),
                        const std::vector<float> &captchaTrailX = std::vector<float>(),
                        const std::vector<float> &captchaTrailY = std::vector<float>()) = 0;

    // force update session right now without regard to scheduling
    virtual void fetchSession() = 0;

    // force update the server credentials(openvpn and ikev2) and openvpn config right now without regard to scheduling
    // Notify with kServerCredentialsUpdated code.
    virtual void fetchServerCredentials() = 0;

    // return current authHash or empty string, if no authHash
    virtual std::string authHash() = 0;
    // remove all saved API data from persistent settings
    virtual void removeFromPersistentSettings() = 0;

    // makes an immediate call to check update and runs a regular update every 24 hours
    virtual void checkUpdate(UpdateChannel channel, const std::string &appVersion, const std::string &appBuild,
                             const std::string &osVersion, const std::string &osBuild) = 0;

    // pcpid used for Notifications API call
    virtual void setNotificationPcpid(const std::string &pcpid) = 0;

    // appleId or gpDeviceId (ios or android) device ID, set them empty if they are not required
    virtual void setMobileDeviceId(const std::string &appleId, const std::string &gpDeviceId) = 0;

    // backup parameter for session and getServers API calls
    // -1: omit parameter, 0: request primary IPs, 1: request backup/failover IPs
    virtual void setBackup(std::int32_t backup) = 0;

    // the following functions return the current API data in json format
    virtual std::string sessionStatus() const = 0;
    virtual std::string portMap() const = 0;
    virtual std::shared_ptr<WSNetServerLocations> serverLocations() const = 0;
    virtual std::string staticIps() const = 0;
    virtual std::string serverCredentialsOvpn() const = 0;
    virtual std::string serverCredentialsIkev2() const = 0;
    virtual std::string serverConfigs() const = 0;
    virtual std::string notifications() const = 0;
    virtual std::string checkUpdate() const = 0;
    virtual std::string authTokenResult() const = 0;
    virtual std::string amneziawgUnblockParams() const = 0;
    virtual std::string amneziawgConfigId() const = 0;
    // True once a session from the API has had res_data (the API sells residential data), until logout. A later session
    // without it does not turn it off. Read it after kLoginOk, then on each kResidentialDataUpdated.
    virtual bool isResidentialDataAvailable() const = 0;
    // GET /ResidentialData's answer (see WSNetServerAPI::residentialData) while isResidentialDataAvailable(), else empty.
    // Fetched for Pro accounts within a second of it becoming available or of becoming Pro, then with the locations.
    // kLoginOk does not wait for it. An account that stops being Pro keeps the last answer until logout.
    virtual std::string residentialData() const = 0;

    // this function is for debugging purposes, allows to set arbitrary resource update intervals
    virtual void setUpdateIntervals(int sessionInDisconnectedStateMs, int sessionInConnectedStateMs,
                                    int locationsMs, int staticIpsMs, int serverConfigsAndCredentialsMs,
                                    int portMapMs, int notificationsMs, int checkUpdateMs, int amneziawgUnblockParamsMs) = 0;

    // login with a passkey: credentialJson is the platform's WebAuthn assertion JSON and challengeId the
    // challenge_id it answers, both as in WSNetServerAPI::loginWithPasskey
    // optionally send captcha data
    // Returns the result in the notifications kLoginOk/kLoginFailed
    // Unlike login, the request is not sent again after a network error (no answer, or an HTTP 5xx): it is reported
    // at once as kLoginFailed with kNoApiConnectivity. The request may have reached the API, which spends the
    // challenge on the first request it gets, so get new options and a new credential before trying again.
    // kNoConnectivity (the device is offline, nothing was sent) and kInvalidSecurityToken (708, a wrong or expired
    // captcha/secure token) leave the challenge unspent: call again with the same credentialJson and challengeId,
    // and for kInvalidSecurityToken a new secure token.
    virtual void loginWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                  const std::string &secureToken,
                                  const std::string &captchaSolution = std::string(),
                                  const std::vector<float> &captchaTrailX = std::vector<float>(),
                                  const std::vector<float> &captchaTrailY = std::vector<float>()) = 0;

    // signup with a passkey in place of username/password, the other parameters are the same as in signup
    // Returns the result in the notifications kLoginOk/kLoginFailed
    // Network errors, kNoConnectivity and kInvalidSecurityToken are as described for loginWithPasskey. After
    // kNoApiConnectivity the account may have been created although no answer arrived.
    virtual void signupWithPasskey(const std::string &credentialJson, const std::string &challengeId,
                                   const std::string &referringUsername,
                                   const std::string &email, const std::string &voucherCode,
                                   const std::string &secureToken,
                                   const std::string &captchaSolution = std::string(),
                                   const std::vector<float> &captchaTrailX = std::vector<float>(),
                                   const std::vector<float> &captchaTrailY = std::vector<float>()) = 0;

};

} // namespace wsnet
