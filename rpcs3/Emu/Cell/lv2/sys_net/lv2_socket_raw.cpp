#include "stdafx.h"
#include "lv2_socket_raw.h"
#include "Emu/NP/vport0.h"
#include "Emu/NP/np_helpers.h"

#ifdef _WIN32
#include <iphlpapi.h>
#include <icmpapi.h>
#endif

LOG_CHANNEL(sys_net);

template <typename T>
struct socket_raw_logging
{
	socket_raw_logging() = default;

	socket_raw_logging(const socket_raw_logging&) = delete;
	socket_raw_logging& operator=(const socket_raw_logging&) = delete;

	atomic_t<bool> logged = false;
};

#define LOG_ONCE(raw_var, message)                                              \
	if (!g_fxo->get<socket_raw_logging<class raw_var>>().logged.exchange(true)) \
	{                                                                           \
		sys_net.todo(message);                                                  \
	}

namespace
{
	constexpr u8 ICMP_ECHO_REPLY_TYPE   = 0;
	constexpr u8 ICMP_ECHO_REQUEST_TYPE = 8;
	constexpr u32 ICMP_ECHO_TIMEOUT_MS  = 1000;

	u16 internet_checksum(const u8* data, usz size)
	{
		u32 sum = 0;
		for (usz i = 0; i + 1 < size; i += 2)
			sum += (data[i] << 8) | data[i + 1];
		if (size & 1)
			sum += data[size - 1] << 8;
		while (sum >> 16)
			sum = (sum & 0xffff) + (sum >> 16);
		return static_cast<u16>(~sum);
	}
} // namespace

struct lv2_socket_raw::icmp_echo
{
	lv2_socket_raw* owner = nullptr;
	u32 addr = 0;            // Destination, network order
	std::vector<u8> request; // ICMP message sent by the game
	bool done = false;                // Set (with the socket mutex held) once the request has completed
	std::atomic<bool> finished = false; // Set when the completion callback no longer uses this request
#ifdef _WIN32
	HANDLE event = nullptr;
	HANDLE wait = nullptr;
	std::vector<u8> reply_buf;

	~icmp_echo()
	{
		if (wait)
		{
			// Waits for a running completion callback
			UnregisterWaitEx(wait, INVALID_HANDLE_VALUE);
		}
		if (event)
		{
			// The reply buffer must stay valid until the request completes
			WaitForSingleObject(event, ICMP_ECHO_TIMEOUT_MS + 500);
			CloseHandle(event);
		}
	}

	// Runs on a thread pool thread when the echo request completes or times out
	static void CALLBACK on_complete(void* ctx, BOOLEAN /*timed_out*/)
	{
		auto* echo = static_cast<icmp_echo*>(ctx);
		lv2_socket_raw& sock = *echo->owner;
		{
			std::lock_guard lock(sock.mutex);

			if (!echo->done)
			{
				echo->done = true;

				if (IcmpParseReplies(echo->reply_buf.data(), ::size32(echo->reply_buf)) != 0)
				{
					const auto* reply = reinterpret_cast<const ICMP_ECHO_REPLY*>(echo->reply_buf.data());
					if (reply->Status == IP_SUCCESS)
					{
						sys_net.trace("[RAW] ICMP echo reply in %u ms", reply->RoundTripTime);
						// May wake a reader, which releases finished requests: not this one, it isn't finished yet
						sock.queue_icmp_reply(echo->addr, echo->request);
					}
				}
			}
		}
		echo->finished = true;
	}
#endif
};

lv2_socket_raw::lv2_socket_raw(lv2_socket_family family, lv2_socket_type type, lv2_ip_protocol protocol)
	: lv2_socket(family, type, protocol)
{
}

lv2_socket_raw::lv2_socket_raw(utils::serial& ar, lv2_socket_type type)
	: lv2_socket(stx::make_exact(ar), type)
{
}

lv2_socket_raw::~lv2_socket_raw() noexcept
{
	icmp_pending.clear();
#ifdef _WIN32
	if (icmp_handle)
		IcmpCloseHandle(icmp_handle);
#endif
}

void lv2_socket_raw::queue_icmp_reply(u32 addr, const std::vector<u8>& request)
{
	// IPv4 header followed by the echo reply, as a BSD raw socket returns it
	std::vector<u8> packet(20 + request.size());
	packet[0] = 0x45; // Version 4, 20 byte header
	packet[2] = static_cast<u8>(packet.size() >> 8);
	packet[3] = static_cast<u8>(packet.size());
	packet[8] = 64; // TTL
	packet[9] = SYS_NET_IPPROTO_ICMP;
	std::memcpy(&packet[12], &addr, 4); // Source: the pinged host
	const u16 ip_checksum = internet_checksum(packet.data(), 20);
	packet[10] = static_cast<u8>(ip_checksum >> 8);
	packet[11] = static_cast<u8>(ip_checksum);

	u8* icmp = packet.data() + 20;
	std::memcpy(icmp, request.data(), request.size()); // Identifier, sequence number and data are echoed
	icmp[0] = ICMP_ECHO_REPLY_TYPE;
	icmp[1] = 0;
	icmp[2] = icmp[3] = 0;
	const u16 icmp_checksum = internet_checksum(icmp, request.size());
	icmp[2] = static_cast<u8>(icmp_checksum >> 8);
	icmp[3] = static_cast<u8>(icmp_checksum);

	icmp_replies.emplace_back(std::move(packet), addr);

	// Wake up threads blocked in recvfrom or poll
	if (events.test_and_reset(lv2_socket::poll_t::read))
	{
		bs_t<lv2_socket::poll_t> read_event = lv2_socket::poll_t::read;
		for (auto it = queue.begin(); it != queue.end();)
		{
			if (it->second(read_event))
			{
				it = queue.erase(it);
				continue;
			}
			it++;
		}

		if (queue.empty())
		{
			events.store({});
		}
	}
}

void lv2_socket_raw::collect_icmp_replies()
{
	// Replies are queued by the completion callback: only release the finished requests here
	std::erase_if(icmp_pending, [](const std::unique_ptr<icmp_echo>& echo) { return echo->finished.load(); });
}

void lv2_socket_raw::save(utils::serial& ar)
{
	lv2_socket::save(ar, true);
}

std::tuple<bool, s32, shared_ptr<lv2_socket>, sys_net_sockaddr> lv2_socket_raw::accept([[maybe_unused]] bool is_lock)
{
	sys_net.fatal("[RAW] accept() called on a RAW socket");
	return {};
}

std::optional<s32> lv2_socket_raw::connect([[maybe_unused]] const sys_net_sockaddr& addr)
{
	sys_net.fatal("[RAW] connect() called on a RAW socket");
	return CELL_OK;
}

s32 lv2_socket_raw::connect_followup()
{
	sys_net.fatal("[RAW] connect_followup() called on a RAW socket");
	return CELL_OK;
}

std::pair<s32, sys_net_sockaddr> lv2_socket_raw::getpeername()
{
	LOG_ONCE(raw_getpeername, "[RAW] getpeername() called on a RAW socket");
	return {};
}

s32 lv2_socket_raw::listen([[maybe_unused]] s32 backlog)
{
	LOG_ONCE(raw_listen, "[RAW] listen() called on a RAW socket");
	return {};
}

s32 lv2_socket_raw::bind([[maybe_unused]] const sys_net_sockaddr& addr)
{
	LOG_ONCE(raw_bind, "lv2_socket_raw::bind");
	return {};
}

std::pair<s32, sys_net_sockaddr> lv2_socket_raw::getsockname()
{
	LOG_ONCE(raw_getsockname, "lv2_socket_raw::getsockname");
	return {};
}

std::tuple<s32, lv2_socket::sockopt_data, u32> lv2_socket_raw::getsockopt([[maybe_unused]] s32 level, [[maybe_unused]] s32 optname, [[maybe_unused]] u32 len)
{
	LOG_ONCE(raw_getsockopt, "lv2_socket_raw::getsockopt");
	return {};
}

s32 lv2_socket_raw::setsockopt(s32 level, s32 optname, const std::vector<u8>& optval)
{
	LOG_ONCE(raw_setsockopt, "lv2_socket_raw::setsockopt");

	// TODO
	int native_int = *reinterpret_cast<const be_t<s32>*>(optval.data());

	if (level == SYS_NET_SOL_SOCKET && optname == SYS_NET_SO_NBIO)
	{
		so_nbio = native_int;
	}

	return {};
}

std::optional<std::tuple<s32, std::vector<u8>, sys_net_sockaddr>> lv2_socket_raw::recvfrom(s32 flags, [[maybe_unused]] u32 len, [[maybe_unused]] bool is_lock)
{
	std::unique_lock<shared_mutex> lock(mutex, std::defer_lock);
	if (is_lock)
		lock.lock();

	collect_icmp_replies();

	if (icmp_replies.empty())
	{
		if (so_nbio || (flags & SYS_NET_MSG_DONTWAIT))
		{
			return {{-SYS_NET_EWOULDBLOCK, {}, {}}};
		}

		LOG_ONCE(raw_recvfrom, "lv2_socket_raw::recvfrom: blocking receive");
		return {};
	}

	auto [packet, addr] = std::move(icmp_replies.front());
	icmp_replies.pop_front();

	const u32 size = std::min(len, ::size32(packet));
	packet.resize(len);

	sys_net_sockaddr_in sin{};
	sin.sin_len = sizeof(sys_net_sockaddr_in);
	sin.sin_family = SYS_NET_AF_INET;
	std::memcpy(&sin.sin_addr, &addr, 4);

	sys_net_sockaddr sn_addr{};
	std::memcpy(&sn_addr, &sin, sizeof(sin));

	return {{static_cast<s32>(size), std::move(packet), sn_addr}};
}

std::optional<s32> lv2_socket_raw::sendto([[maybe_unused]] s32 flags, [[maybe_unused]] const std::vector<u8>& buf, [[maybe_unused]] std::optional<sys_net_sockaddr> opt_sn_addr, [[maybe_unused]] bool is_lock)
{
	if (protocol != SYS_NET_IPPROTO_ICMP || buf.size() < 8 || buf[0] != ICMP_ECHO_REQUEST_TYPE || !opt_sn_addr)
	{
		LOG_ONCE(raw_sendto, "lv2_socket_raw::sendto: only ICMP echo requests are emulated");
		return ::size32(buf);
	}

	const auto* sin = reinterpret_cast<const sys_net_sockaddr_in*>(&*opt_sn_addr);
	u32 addr;
	std::memcpy(&addr, &sin->sin_addr, 4);

	std::unique_lock<shared_mutex> lock(mutex, std::defer_lock);
	if (is_lock)
		lock.lock();

	collect_icmp_replies();
	sys_net.trace("[RAW] ICMP echo request to %s", np::ip_to_string(addr));

#ifdef _WIN32
	if (!icmp_handle)
	{
		const HANDLE handle = IcmpCreateFile();
		if (handle == INVALID_HANDLE_VALUE)
		{
			sys_net.error("[RAW] IcmpCreateFile failed: %u", GetLastError());
			return ::size32(buf);
		}
		icmp_handle = handle;
	}

	auto echo = std::make_unique<icmp_echo>();
	echo->owner = this;
	echo->addr = addr;
	echo->request = buf;
	echo->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	echo->reply_buf.resize(sizeof(ICMP_ECHO_REPLY) + buf.size() + 8 + 64);

	// The host builds its own ICMP header: the game's identifier and sequence number are restored in the reply
	const u32 res = IcmpSendEcho2(icmp_handle, echo->event, nullptr, nullptr, addr, const_cast<u8*>(buf.data()) + 8, static_cast<WORD>(buf.size() - 8),
		nullptr, echo->reply_buf.data(), ::size32(echo->reply_buf), ICMP_ECHO_TIMEOUT_MS);

	if (res == 0 && GetLastError() != ERROR_IO_PENDING)
	{
		sys_net.trace("[RAW] IcmpSendEcho2 failed: %u", GetLastError());
		return ::size32(buf);
	}

	// The callback needs the socket mutex, which is held here, so it can only run after this returns
	if (!RegisterWaitForSingleObject(&echo->wait, echo->event, &icmp_echo::on_complete, echo.get(), INFINITE, WT_EXECUTEONLYONCE))
	{
		sys_net.error("[RAW] RegisterWaitForSingleObject failed: %u", GetLastError());
		echo->wait = nullptr;
		echo->done = true;
		echo->finished = true;
	}

	icmp_pending.push_back(std::move(echo));
#else
	// No unprivileged ICMP API is used here: answer immediately so the game still gets a latency sample
	LOG_ONCE(raw_sendto_icmp, "lv2_socket_raw::sendto: ICMP echo replies are simulated on this platform");
	queue_icmp_reply(addr, buf);
#endif

	return ::size32(buf);
}

std::optional<s32> lv2_socket_raw::sendmsg([[maybe_unused]] s32 flags, [[maybe_unused]] const sys_net_msghdr& msg, [[maybe_unused]] bool is_lock)
{
	LOG_ONCE(raw_sendmsg, "lv2_socket_raw::sendmsg");
	return {};
}

void lv2_socket_raw::close()
{
	LOG_ONCE(raw_close, "lv2_socket_raw::close");
}

s32 lv2_socket_raw::shutdown([[maybe_unused]] s32 how)
{
	LOG_ONCE(raw_shutdown, "lv2_socket_raw::shutdown");
	return {};
}

void lv2_socket_raw::poll(sys_net_pollfd& sn_pfd, [[maybe_unused]] pollfd& native_pfd)
{
	std::lock_guard lock(mutex);
	collect_icmp_replies();

	if ((sn_pfd.events & SYS_NET_POLLIN) && !icmp_replies.empty())
		sn_pfd.revents |= SYS_NET_POLLIN;

	if (sn_pfd.events & SYS_NET_POLLOUT)
		sn_pfd.revents |= SYS_NET_POLLOUT;
}

void lv2_socket_raw::get_sockinfo(sys_net_sockinfo_t& info)
{
	info.state = SYS_NET_STATE_UNKNOWN;
}

std::tuple<bool, bool, bool> lv2_socket_raw::select(bs_t<lv2_socket::poll_t> selected, [[maybe_unused]] pollfd& native_pfd)
{
	std::lock_guard lock(mutex);
	collect_icmp_replies();

	const bool read_set = (selected & lv2_socket::poll_t::read) && !icmp_replies.empty();
	const bool write_set = !!(selected & lv2_socket::poll_t::write);
	return {read_set, write_set, false};
}
