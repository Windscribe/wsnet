#pragma once

#include <algorithm>
#include <cstdint>
#include <random>
#include <string>
#include <vector>
#include "WSNetEmergencyConnectEndpoint.h"

namespace wsnet {

struct EmergencyEndpointSpec
{
    std::string ip;
    std::uint16_t port;
    Protocol protocol;
};

// The order in which the apps try the emergency connect servers.
//
// Every server is offered the same way, whether it came from the econnect DNS record or is
// hard-coded: once over UDP and once over TCP, on the same port. The servers are shuffled. The
// first pass has each server once, its protocol picked at random; the second pass has each server
// again, in the same order, over the other protocol. So:
// - the first endpoint, where most connections end, is any server over either protocol, with equal chance;
// - a client that moves on after a failure tries every server before it retries one.
// An IP that is both in DNS and hard-coded is listed once.
template<typename Rng>
std::vector<EmergencyEndpointSpec> emergencyEndpointOrder(const std::vector<std::string> &dnsIps,
                                                         const std::vector<std::string> &hardcodedIps,
                                                         std::uint16_t port,
                                                         Rng &rng)
{
    std::vector<std::string> servers;
    auto addServer = [&servers](const std::string &ip) {
        if (!ip.empty() && std::find(servers.begin(), servers.end(), ip) == servers.end())
            servers.push_back(ip);
    };
    for (const auto &ip : dnsIps)
        addServer(ip);
    for (const auto &ip : hardcodedIps)
        addServer(ip);

    std::shuffle(servers.begin(), servers.end(), rng);

    std::bernoulli_distribution udpFirst(0.5);
    std::vector<Protocol> firstProtocol;
    for (std::size_t i = 0; i < servers.size(); ++i)
        firstProtocol.push_back(udpFirst(rng) ? Protocol::kUdp : Protocol::kTcp);

    std::vector<EmergencyEndpointSpec> order;
    for (std::size_t i = 0; i < servers.size(); ++i)
        order.push_back({servers[i], port, firstProtocol[i]});
    for (std::size_t i = 0; i < servers.size(); ++i)
        order.push_back({servers[i], port, firstProtocol[i] == Protocol::kUdp ? Protocol::kTcp : Protocol::kUdp});
    return order;
}

} // namespace wsnet
