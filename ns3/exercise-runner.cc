// SPDX-License-Identifier: GPL-2.0-only
// One isolated client--router--server scenario. Transport/IP belongs to ns-3.
#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <vector>
using namespace ns3;

static std::ofstream events;
static void Event(const std::string& text) {
    events << std::fixed << std::setprecision(9) << Simulator::Now().GetSeconds()
           << '\t' << text << '\n';
}

// TCP indices count data attempts, preserving handshakes/ACKs/FINs.
// UDP indices count IPv4 packets, including individual fragments.
class DataLoss : public ErrorModel {
public:
    bool udp = false;
    double probability = 0;
    std::set<uint32_t> indices;
    Ptr<UniformRandomVariable> random = CreateObject<UniformRandomVariable>();
    std::string direction;
private:
    uint32_t count = 0;
    bool DoCorrupt(Ptr<Packet> original) override {
        auto p = original->Copy();
        PppHeader ppp; p->RemoveHeader(ppp);
        Ipv4Header ip; p->RemoveHeader(ip);
        if (udp) {
            if (ip.GetProtocol() != 17) return false;
            ++count;
            bool drop = indices.count(count) || random->GetValue() < probability;
            if (drop) Event("DROP_IP " + direction + " index=" + std::to_string(count) +
                            " offset=" + std::to_string(ip.GetFragmentOffset()) +
                            " MF=" + std::to_string(!ip.IsLastFragment()));
            return drop;
        }
        if (ip.GetProtocol() != 6 || ip.GetFragmentOffset() != 0 || !ip.IsLastFragment()) return false;
        TcpHeader tcp; p->RemoveHeader(tcp);
        if (!p->GetSize()) return false;
        ++count;
        bool drop = indices.count(count) || random->GetValue() < probability;
        if (drop) Event("DROP " + direction + " seq=" + std::to_string(tcp.GetSequenceNumber().GetValue()) +
                        " bytes=" + std::to_string(p->GetSize()) + " attempt=" + std::to_string(count));
        return drop;
    }
    void DoReset() override { count = 0; }
};

static std::string Hex(const std::string& data) {
    std::ostringstream result;
    for (unsigned char c : data) result << std::hex << std::setfill('0') << std::setw(2) << unsigned(c);
    return result.str();
}
static std::string Contents(Ptr<Packet> packet) {
    std::string data(packet->GetSize(), '\0');
    packet->CopyData(reinterpret_cast<uint8_t*>(data.data()), data.size());
    return data;
}
class UdpCommandEcho {
public:
    Ptr<Socket> client, server;
    std::vector<std::string> chunks;
    std::string received, echoed;
    uint32_t sent = 0;
    bool failed = false;
    void Send(uint32_t index) {
        const auto& chunk = chunks[index];
        int n = client->Send(Create<Packet>(reinterpret_cast<const uint8_t*>(chunk.data()), chunk.size()));
        if (n != int(chunk.size())) { failed = true; Event("UDP_SEND_FAILED"); return; }
        ++sent;
        Event("UDP_SEND chunk=" + std::to_string(index+1) + " payload_hex=" + Hex(chunk));
    }
    void ReadServer(Ptr<Socket> socket) {
        Address source;
        while (auto packet = socket->RecvFrom(source)) {
            auto data = Contents(packet);
            received += data;
            Event("UDP_SERVER_RECEIVE payload_hex=" + Hex(data));
            if (socket->SendTo(packet,0,source) != int(data.size())) {
                failed = true; Event("UDP_ECHO_SEND_FAILED");
            }
        }
    }
    void ReadClient(Ptr<Socket> socket) {
        while (auto packet = socket->Recv()) {
            auto data = Contents(packet);
            echoed += data;
            Event("UDP_ECHO_RECEIVE payload_hex=" + Hex(data));
        }
    }
};

static void TraceTx(std::string direction, uint32_t* highest,
                    Ptr<const Packet> packet, const TcpHeader& header,
                    Ptr<const TcpSocketBase>) {
    if (!packet->GetSize()) return;
    uint32_t seq = header.GetSequenceNumber().GetValue();
    if (seq < *highest) Event("RETRANSMIT " + direction + " seq=" + std::to_string(seq) +
                             " bytes=" + std::to_string(packet->GetSize()));
    *highest = std::max(*highest, seq + packet->GetSize());
}

class Exchange {
public:
    bool http = false, httpSequence = false;
    uint32_t bodySize = 1000, uploadSize = 5000, readRate = 10000, clientReadRate = 0;
    uint32_t serverUploadSize = 0, postBodySize = 256;
    Ptr<Socket> listener, client, server;
    std::string request, response, postRequest;
    uint32_t clientSent = 0, serverSent = 0, uploadReceived = 0;
    uint32_t clientHighest = 0, serverHighest = 0;
    std::string requestReceived, responseReceived;
    double readCredit = 0, clientReadCredit = 0;
    bool clientFinReceived = false;
    bool clientEof = false, serverEof = false, replied = false;
    bool postStarted = false, postReceived = false;

    void CloseAfterCallback(Ptr<Socket> socket) {
        // Let ns-3 finish processing the current ACK/FIN before changing state.
        socket->SetSendCallback(MakeNullCallback<void, Ptr<Socket>, uint32_t>());
        Simulator::ScheduleNow([socket]() { socket->Close(); });
    }
    void Pump(Ptr<Socket> socket, uint32_t) {
        bool isClient = socket == client;
        if (!isClient && !(http ? replied : serverUploadSize > 0)) return;
        const std::string& data = isClient ? request : response;
        auto& sent = isClient ? clientSent : serverSent;
        while (sent < data.size()) {
            uint32_t n = std::min<uint32_t>(socket->GetTxAvailable(), data.size() - sent);
            if (!n) return;
            int accepted = socket->Send(Create<Packet>(reinterpret_cast<const uint8_t*>(data.data()+sent), n));
            if (accepted <= 0) return;
            sent += accepted;
        }
        // Wait for all bytes to be ACKed, so FIN travels without a data payload.
        // ns-3.44 otherwise ACKs the final data+FIN twice in separate code paths.
        bool uploadOnly = !http && !serverUploadSize;
        bool serverDone = http ? !httpSequence || postReceived : uploadReceived == uploadSize;
        if (isClient ? uploadOnly : serverDone) {
            UintegerValue capacity;
            socket->GetAttribute("SndBufSize", capacity);
            if (socket->GetTxAvailable() == capacity.Get()) CloseAfterCallback(socket);
        }
    }
    void Connected(Ptr<Socket> socket) {
        Pump(socket, 0);
        if ((http || serverUploadSize) && clientReadRate)
            Simulator::Schedule(Seconds(0.01), &Exchange::ReadClientTick, this);
    }
    void Failed(Ptr<Socket>) { Event("CONNECT_FAILED"); }
    bool Accept(Ptr<Socket>, const Address&) { return true; }
    void Accepted(Ptr<Socket> socket, const Address&) {
        server = socket;
        server->TraceConnectWithoutContext("Tx", MakeBoundCallback(&TraceTx, std::string("s2c"), &serverHighest));
        server->SetSendCallback(MakeCallback(&Exchange::Pump, this));
        if (http) server->SetRecvCallback(MakeCallback(&Exchange::ReadServer, this));
        else Simulator::Schedule(Seconds(0.01), &Exchange::ReadUpload, this);
        if (serverUploadSize) Pump(socket, 0);
    }
    void ReadServer(Ptr<Socket> socket) {
        while (auto packet = socket->Recv()) {
            if (!packet->GetSize()) { serverEof = true; return; }
            std::string chunk(packet->GetSize(), '\0');
            packet->CopyData(reinterpret_cast<uint8_t*>(chunk.data()), chunk.size());
            requestReceived += chunk;
        }
        bool awaitingPost = postStarted && !postReceived;
        if ((replied && !awaitingPost) || requestReceived.size() < request.size()) return;
        if (requestReceived != request) { Event("INVALID_HTTP_REQUEST"); return; }
        if (awaitingPost) {
            postReceived = true;
            Event("HTTP_POST_COMPLETE bytes=" + std::to_string(postRequest.size()));
            response += "HTTP/1.1 201 Created\r\nLocation: /submissions/1\r\n"
                        "Content-Length: 0\r\nConnection: close\r\n\r\n";
        } else {
            replied = true;
            Event("HTTP_REQUEST_COMPLETE bytes=" + std::to_string(requestReceived.size()));
        }
        Pump(socket, 0);
    }
    void ClientClosed(Ptr<Socket> socket) {
        clientFinReceived = true;
        // FIN acknowledges TCP delivery, not application consumption. Drain first.
        if (clientEof || responseReceived != response) return;
        clientEof = true;
        Event(std::string(http ? "HTTP_RESPONSE_COMPLETE" : "TCP_CLIENT_RECEIVE_COMPLETE") +
              " bytes=" + std::to_string(responseReceived.size()));
        CloseAfterCallback(socket);
    }
    void ReadClient(Ptr<Socket> socket) { ReadClientData(socket, UINT32_MAX); }
    void ReadClientData(Ptr<Socket> socket, uint32_t budget) {
        while (budget) {
            auto packet = socket->Recv(budget, 0);
            if (!packet) break;
            if (!packet->GetSize()) {
                ClientClosed(socket);
                return;
            }
            std::string chunk(packet->GetSize(), '\0');
            packet->CopyData(reinterpret_cast<uint8_t*>(chunk.data()), chunk.size());
            responseReceived += chunk;
            budget -= packet->GetSize();
        }
        if (httpSequence && !postStarted && responseReceived == response) {
            postStarted = true;
            Event("HTTP_GET_RESPONSE_COMPLETE bytes=" + std::to_string(responseReceived.size()));
            request += postRequest;
            Pump(socket, 0);
        }
        if (clientFinReceived && responseReceived.size() == response.size()) ClientClosed(socket);
    }
    void ReadClientTick() {
        clientReadCredit += clientReadRate / 100.0;
        auto budget = static_cast<uint32_t>(clientReadCredit);
        clientReadCredit -= budget;
        ReadClientData(client, budget);
        if (!clientEof) Simulator::Schedule(Seconds(0.01), &Exchange::ReadClientTick, this);
    }
    void ReadUpload() {
        // Fixed read ticks keep backpressure independent from packet arrival times.
        readCredit += readRate / 100.0;
        uint32_t budget = static_cast<uint32_t>(readCredit);
        readCredit -= budget;
        while (budget) {
            auto packet = server->Recv(budget, 0);
            if (!packet) break;
            if (!packet->GetSize()) { serverEof = true; server->Close(); break; }
            uploadReceived += packet->GetSize(); budget -= packet->GetSize();
        }
        if (serverUploadSize && uploadReceived == uploadSize) {
            Event("TCP_SERVER_RECEIVE_COMPLETE bytes=" + std::to_string(uploadReceived));
            Pump(server, 0);
            return;
        }
        if (!serverEof) Simulator::Schedule(Seconds(0.01), &Exchange::ReadUpload, this);
    }
    bool Complete() const {
        if (http)
            return clientEof && responseReceived == response && requestReceived == request &&
                   (!httpSequence || postReceived);
        return uploadReceived == uploadSize && (serverUploadSize ? clientEof : serverEof);
    }
};

static void SetAddress(Ptr<Node> node, Ptr<NetDevice> device, const char* address) {
    auto ip = node->GetObject<Ipv4>();
    auto index = ip->AddInterface(device);
    ip->AddAddress(index, Ipv4InterfaceAddress(Ipv4Address(address), Ipv4Mask("255.255.255.255")));
    ip->SetUp(index);
}
static void Route(Ptr<Node> node, const std::string& destination, uint32_t interface) {
    Ipv4StaticRoutingHelper helper;
    helper.GetStaticRouting(node->GetObject<Ipv4>())->AddHostRouteTo(Ipv4Address(destination.c_str()), interface);
}
static std::set<uint32_t> ParseIndices(const std::string& input) {
    std::set<uint32_t> result; std::istringstream stream(input); std::string item;
    while (std::getline(stream, item, ',')) result.insert(std::stoul(item));
    return result;
}
int main(int argc, char** argv) {
    std::string clientIp="192.168.0.10", serverIp="10.0.0.20", output="flow", dropsC2s, dropsS2c;
    uint32_t clientPort=40000, serverPort=80, mss=536, maxIpPayload=1480, seed=42;
    uint32_t window=65535, clientWindow=131072; bool sack=false, fast=true, fragment=true, windowScaling=true;
    int32_t windowScale=-1;
    double lossC2s=0, lossS2c=0, fixedRto=1, duration=120, startTime=0, propagationDelayMs=5;
    Exchange app;
    UdpCommandEcho udpApp;
    bool udp=false; std::string commandHex, dropIpC2s, dropIpS2c;
    double sendIntervalMs=100;
    CommandLine cmd;
#define ARG(name, value) cmd.AddValue(name, name, value)
    ARG("client_ip",clientIp); ARG("server_ip",serverIp); ARG("client_port",clientPort); ARG("server_port",serverPort);
    ARG("mss",mss); ARG("max_ip_payload",maxIpPayload); ARG("seed",seed); ARG("output",output);
    ARG("http",app.http); ARG("http_body_resp_size",app.bodySize); ARG("app_bytes_to_send",app.uploadSize);
    ARG("app_bytes_to_send_server",app.serverUploadSize);
    ARG("http_sequence",app.httpSequence); ARG("http_post_body_size",app.postBodySize);
    ARG("app_read_rate_client",app.clientReadRate);
    ARG("init_client_window",clientWindow); ARG("init_server_window",window); ARG("app_read_rate_server",app.readRate);
    ARG("window_scaling",windowScaling); ARG("window_scale",windowScale);
    ARG("enable_sack",sack); ARG("fast_retx",fast); ARG("ip_frag",fragment);
    ARG("loss_prob_c2s",lossC2s); ARG("loss_prob_s2c",lossS2c);
    ARG("drop_data_c2s",dropsC2s); ARG("drop_data_s2c",dropsS2c);
    ARG("propagation_delay_ms",propagationDelayMs);
    ARG("rto_timer",fixedRto); ARG("duration",duration); ARG("start_time",startTime);
    ARG("udp",udp); ARG("command_hex",commandHex); ARG("send_interval_ms",sendIntervalMs);
    ARG("drop_ip_c2s",dropIpC2s); ARG("drop_ip_s2c",dropIpS2c);
#undef ARG
    cmd.Parse(argc, argv);
    RngSeedManager::SetSeed(seed); RngSeedManager::SetRun(1);
    GlobalValue::Bind("ChecksumEnabled", BooleanValue(true));
    Config::SetDefault("ns3::TcpL4Protocol::SocketType", TypeIdValue(TcpLinuxReno::GetTypeId()));
    Config::SetDefault("ns3::TcpL4Protocol::RecoveryType", TypeIdValue(TcpClassicRecovery::GetTypeId()));
    Config::SetDefault("ns3::TcpSocket::InitialCwnd", UintegerValue(1));
    Config::SetDefault("ns3::TcpSocket::SegmentSize", UintegerValue(mss));
    Config::SetDefault("ns3::TcpSocket::DelAckCount", UintegerValue(1));
    Config::SetDefault("ns3::TcpSocket::SndBufSize", UintegerValue(1048576));
    GlobalValue::Bind("ExerciseWindowScale", IntegerValue(windowScale));
    Config::SetDefault("ns3::TcpSocketBase::WindowScaling", BooleanValue(windowScaling));
    Config::SetDefault("ns3::TcpSocketBase::Sack", BooleanValue(sack));
    Config::SetDefault("ns3::TcpSocketBase::Timestamp", BooleanValue(false));
    Config::SetDefault("ns3::TcpSocketBase::MinRto", TimeValue(Seconds(fixedRto)));
    Config::SetDefault("ns3::TcpSocketBase::ReTxThreshold", UintegerValue(fast ? 3 : UINT32_MAX));
    Config::SetDefault("ns3::TcpSocketBase::LimitedTransmit", BooleanValue(fast));
    events.open(output + ".events");
    NodeContainer nodes; nodes.Create(3);
    InternetStackHelper internet; internet.Install(nodes);
    PointToPointHelper link;
    // Hold even a maximum-size UDP datagram fragmented at the minimum allowed MTU.
    if (udp) link.SetQueue("ns3::DropTailQueue<Packet>","MaxSize",QueueSizeValue(QueueSize("4096p")));
    link.SetDeviceAttribute("DataRate", StringValue("10Mbps"));
    link.SetChannelAttribute("Delay", TimeValue(Seconds(propagationDelayMs / 1000.0)));
    // Large client access link. Router fragments server->client packets on its
    // outgoing device, after the server selected the configured TCP segment size.
    link.SetDeviceAttribute("Mtu", UintegerValue(65535));
    auto left = link.Install(nodes.Get(0),nodes.Get(1));
    auto right = link.Install(nodes.Get(1),nodes.Get(2));
    if (fragment) left.Get(1)->SetMtu(maxIpPayload + 20);
    if (udp && fragment) {
        // Fragment at each sender, so outbound IP fragments appear in the client capture.
        left.Get(0)->SetMtu(maxIpPayload + 20);
        right.Get(0)->SetMtu(maxIpPayload + 20);
        right.Get(1)->SetMtu(maxIpPayload + 20);
    }
    SetAddress(nodes.Get(0),left.Get(0),clientIp.c_str());
    SetAddress(nodes.Get(1),left.Get(1),"198.18.0.1");
    SetAddress(nodes.Get(1),right.Get(0),"198.18.0.2");
    SetAddress(nodes.Get(2),right.Get(1),serverIp.c_str());
    Route(nodes.Get(0),serverIp,1); Route(nodes.Get(1),clientIp,1);
    Route(nodes.Get(1),serverIp,2); Route(nodes.Get(2),clientIp,1);
    nodes.Get(1)->GetObject<Ipv4>()->SetAttribute("IpForward",BooleanValue(true));
    auto cLoss=CreateObject<DataLoss>(); cLoss->udp=udp; cLoss->probability=lossC2s;
    cLoss->indices=ParseIndices(udp ? dropIpC2s : dropsC2s);
    cLoss->direction="c2s"; cLoss->random->SetStream(1);
    left.Get(1)->SetAttribute("ReceiveErrorModel", PointerValue(cLoss));
    auto sLoss=CreateObject<DataLoss>(); sLoss->udp=udp; sLoss->probability=lossS2c;
    sLoss->indices=ParseIndices(udp ? dropIpS2c : dropsS2c);
    sLoss->direction="s2c"; sLoss->random->SetStream(2);
    right.Get(0)->SetAttribute("ReceiveErrorModel", PointerValue(sLoss));
    // Client capture includes original outbound data and inbound IP fragments.
    link.EnablePcap(output + ".pcap",left.Get(0),true,true);
    if (udp) {
        std::string command, chunk;
        for (size_t i=0; i<commandHex.size(); i+=2)
            command += char(std::stoul(commandHex.substr(i,2),nullptr,16));
        for (char c : command) {
            chunk += c;
            if (c == ' ') { udpApp.chunks.push_back(chunk); chunk.clear(); }
        }
        if (!chunk.empty()) udpApp.chunks.push_back(chunk);
        udpApp.server=Socket::CreateSocket(nodes.Get(2),UdpSocketFactory::GetTypeId());
        udpApp.client=Socket::CreateSocket(nodes.Get(0),UdpSocketFactory::GetTypeId());
        NS_ABORT_MSG_IF(udpApp.server->Bind(InetSocketAddress(Ipv4Address(serverIp.c_str()),serverPort)) != 0,"UDP server bind failed");
        NS_ABORT_MSG_IF(udpApp.client->Bind(InetSocketAddress(Ipv4Address(clientIp.c_str()),clientPort)) != 0,"UDP client bind failed");
        NS_ABORT_MSG_IF(udpApp.client->Connect(InetSocketAddress(Ipv4Address(serverIp.c_str()),serverPort)) != 0,"UDP connect failed");
        udpApp.server->SetRecvCallback(MakeCallback(&UdpCommandEcho::ReadServer,&udpApp));
        udpApp.client->SetRecvCallback(MakeCallback(&UdpCommandEcho::ReadClient,&udpApp));
        for (uint32_t i=0; i<udpApp.chunks.size(); ++i)
            Simulator::Schedule(Seconds(startTime+0.1+i*sendIntervalMs/1000),&UdpCommandEcho::Send,&udpApp,i);
        Simulator::Stop(Seconds(startTime+duration)); Simulator::Run();
        Event("UDP_SERVER_TEXT payload_hex=" + Hex(udpApp.received));
        Event("UDP_CLIENT_ECHO_TEXT payload_hex=" + Hex(udpApp.echoed));
        bool complete=!udpApp.failed && udpApp.sent == udpApp.chunks.size();
        Event(complete ? "COMPLETE" : "INCOMPLETE");
        Simulator::Destroy(); events.close();
        return complete ? 0 : 2;
    }
    if (app.http) {
        std::string connection = app.httpSequence ? "\r\n" : "Connection: close\r\n\r\n";
        app.request = "GET /index.html HTTP/1.1\r\nHost: lab-http.example\r\n" + connection;
        std::string body(app.bodySize, 'B');
        if (app.httpSequence) {
            auto random = CreateObject<UniformRandomVariable>();
            random->SetStream(3);
            for (char& byte : body) byte = char(random->GetInteger(33, 126));
            app.postRequest = "POST /submissions HTTP/1.1\r\nHost: lab-http.example\r\n"
                              "Content-Type: text/plain\r\nConnection: close\r\nContent-Length: " +
                              std::to_string(app.postBodySize) + "\r\n\r\n" + std::string(app.postBodySize, 'P');
        }
        app.response = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(app.bodySize) +
                       "\r\nContent-Type: text/plain\r\n" + connection + body;
    } else {
        app.request = std::string(app.uploadSize, 'D');
        app.response = std::string(app.serverUploadSize, 'S');
    }
    app.listener=Socket::CreateSocket(nodes.Get(2),TcpSocketFactory::GetTypeId());
    app.listener->SetAttribute("RcvBufSize",UintegerValue(window));
    NS_ABORT_MSG_IF(app.listener->Bind(InetSocketAddress(Ipv4Address(serverIp.c_str()),serverPort)) != 0,"Server bind failed");
    app.listener->Listen();
    app.listener->SetAcceptCallback(MakeCallback(&Exchange::Accept,&app),MakeCallback(&Exchange::Accepted,&app));
    app.client=Socket::CreateSocket(nodes.Get(0),TcpSocketFactory::GetTypeId());
    app.client->SetAttribute("RcvBufSize",UintegerValue(clientWindow));
    NS_ABORT_MSG_IF(app.client->Bind(InetSocketAddress(Ipv4Address(clientIp.c_str()),clientPort)) != 0,"Client bind failed");
    app.client->TraceConnectWithoutContext("Tx", MakeBoundCallback(&TraceTx, std::string("c2s"), &app.clientHighest));
    app.client->SetConnectCallback(MakeCallback(&Exchange::Connected,&app),MakeCallback(&Exchange::Failed,&app));
    app.client->SetSendCallback(MakeCallback(&Exchange::Pump,&app));
    if (app.http || app.serverUploadSize) {
        if (!app.clientReadRate) app.client->SetRecvCallback(MakeCallback(&Exchange::ReadClient,&app));
        app.client->SetCloseCallbacks(MakeCallback(&Exchange::ClientClosed,&app),MakeCallback(&Exchange::Failed,&app));
    }
    Simulator::Schedule(Seconds(startTime + 0.1), [=,&app]() { app.client->Connect(InetSocketAddress(Ipv4Address(serverIp.c_str()),serverPort)); });
    Simulator::Stop(Seconds(startTime + duration)); Simulator::Run();
    bool complete=app.Complete(); Event(complete ? "COMPLETE" : "INCOMPLETE");
    Simulator::Destroy(); events.close();
    return complete ? 0 : 2;
}
