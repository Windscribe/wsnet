#include "emergencyconnect.h"
#include <cmrc/cmrc.hpp>
#include "utils/wsnet_logger.h"
#include "failover/failovercontainer.h"
#include "emergencyconnectendpoint.h"
#include "emergencyconnectorder.h"

#ifndef FAILOVER_CONTAINER_PUBLIC
    #include "privatesettings.h"
#endif

CMRC_DECLARE(wsnet);

namespace wsnet {

EmergencyConnect::EmergencyConnect(boost::asio::io_context &io_context, IFailoverContainer *failoverContainer, WSNetDnsResolver *dnsResolver) :
    io_context_(io_context),
    failoverContainer_(failoverContainer),
    dnsResolver_(dnsResolver)
{
}

EmergencyConnect::~EmergencyConnect()
{
    for (auto &it : dnsRequests_)
        it.second.first->cancel();
}

std::string EmergencyConnect::ovpnConfig() const
{
    auto fs = cmrc::wsnet::get_filesystem();
    assert(fs.is_file("resources/emergency.ovpn"));
    auto ovpn = fs.open("resources/emergency.ovpn");
    return std::string(ovpn.begin(), ovpn.end());
}

std::string EmergencyConnect::username() const
{
#ifndef FAILOVER_CONTAINER_PUBLIC
    return PrivateSettings::instance().emergencyUsername();
#else
    return std::string();
#endif
}

std::string EmergencyConnect::password() const
{
#ifndef FAILOVER_CONTAINER_PUBLIC
    return PrivateSettings::instance().emergencyPassword();
#else
    return std::string();
#endif
}

std::shared_ptr<WSNetCancelableCallback> EmergencyConnect::getIpEndpoints(WSNetEmergencyConnectCallback callback)
{
#ifndef FAILOVER_CONTAINER_PUBLIC
    auto cancelableCallback = std::make_shared<CancelableCallback<WSNetEmergencyConnectCallback>>(callback);
    boost::asio::post(io_context_, [this, cancelableCallback] {
        auto failover = failoverContainer_->failoverById(FAILOVER_OLD_RANDOM_DOMAIN_GENERATION);
        assert(failover);
        std::vector<FailoverData> data;
        bool isSuccess = failover->getData(false, data, nullptr);
        assert(isSuccess);
        assert(data.size() == 1);
        std::string hashedDomain = "econnect." + data[0].domain();

        using namespace std::placeholders;
        auto dnsRequest = dnsResolver_->lookup(hashedDomain, curRequestId_, IpFamily::kIpv4, std::bind(&EmergencyConnect::onDnsResolved, this, _1, _2, _3));
        dnsRequests_[curRequestId_] = std::make_pair(dnsRequest, cancelableCallback);
        curRequestId_++;
    });

    return cancelableCallback;
#else
    return nullptr;
#endif
}

void EmergencyConnect::onDnsResolved(std::uint64_t requestId, const std::string &hostname, std::shared_ptr<WSNetDnsRequestResult> result)
{
#ifndef FAILOVER_CONTAINER_PUBLIC

    boost::asio::post(io_context_, [this, requestId, hostname, result] {
        auto it = dnsRequests_.find(requestId);
        if (it == dnsRequests_.end())
            return;

        std::vector<std::string> dnsIps;
        if (result->error()->isSuccess()) {
            dnsIps = result->ips();
        } else {
            g_logger->warn("EmergencyConnect::onDnsResolved failed. {}", result->error()->toString());
        }

        // The servers from DNS and the hard-coded ones are tried alike: see emergencyEndpointOrder().
        std::mt19937 rng(std::random_device{}());
        auto order = emergencyEndpointOrder(dnsIps, PrivateSettings::instance().emergencyIPs(), kPort, rng);

        std::vector<std::shared_ptr<WSNetEmergencyConnectEndpoint>> endpoints;
        for (const auto &e : order)
            endpoints.push_back(std::make_shared<EmergencyConnectEndpoint>(e.ip, e.port, e.protocol));
        g_logger->info("EmergencyConnect: {} servers ({} from DNS), {} endpoints", endpoints.size() / 2, dnsIps.size(), endpoints.size());

        it->second.second->call(endpoints);
        dnsRequests_.erase(it);
    });
#endif
}


} // namespace wsnet
