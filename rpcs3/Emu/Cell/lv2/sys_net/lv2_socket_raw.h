#pragma once

#include "lv2_socket.h"

#include <deque>
#include <memory>
#include <vector>

class lv2_socket_raw final : public lv2_socket
{
public:
	static constexpr u32 id_type = 1;

	lv2_socket_raw(lv2_socket_family family, lv2_socket_type type, lv2_ip_protocol protocol);
	lv2_socket_raw(utils::serial& ar, lv2_socket_type type);
	~lv2_socket_raw() noexcept override;
	void save(utils::serial& ar);

	std::tuple<bool, s32, shared_ptr<lv2_socket>, sys_net_sockaddr> accept(bool is_lock = true) override;
	s32 bind(const sys_net_sockaddr& addr) override;

	std::optional<s32> connect(const sys_net_sockaddr& addr) override;
	s32 connect_followup() override;

	std::pair<s32, sys_net_sockaddr> getpeername() override;
	std::pair<s32, sys_net_sockaddr> getsockname() override;

	std::tuple<s32, sockopt_data, u32> getsockopt(s32 level, s32 optname, u32 len) override;
	s32 setsockopt(s32 level, s32 optname, const std::vector<u8>& optval) override;

	s32 listen(s32 backlog) override;

	std::optional<std::tuple<s32, std::vector<u8>, sys_net_sockaddr>> recvfrom(s32 flags, u32 len, bool is_lock = true) override;
	std::optional<s32> sendto(s32 flags, const std::vector<u8>& buf, std::optional<sys_net_sockaddr> opt_sn_addr, bool is_lock = true) override;
	std::optional<s32> sendmsg(s32 flags, const sys_net_msghdr& msg, bool is_lock = true) override;

	void close() override;
	s32 shutdown(s32 how) override;

	void poll(sys_net_pollfd& sn_pfd, pollfd& native_pfd) override;
	std::tuple<bool, bool, bool> select(bs_t<poll_t> selected, pollfd& native_pfd) override;
	void get_sockinfo(sys_net_sockinfo_t& info) override;

private:
	// ICMP echo (ping) emulation, used by games to measure the latency to their peers (QoS).
	// Echo requests are sent with the host's ICMP API, which needs no raw socket privileges.
	struct icmp_echo;

	// Called with mutex held
	void collect_icmp_replies();
	void queue_icmp_reply(u32 addr, const std::vector<u8>& request);

	std::vector<std::unique_ptr<icmp_echo>> icmp_pending;
	// Received packets (IPv4 header + ICMP message, as returned by a BSD raw socket) and their source address (network order)
	std::deque<std::pair<std::vector<u8>, u32>> icmp_replies;
#ifdef _WIN32
	void* icmp_handle = nullptr;
#endif
};
