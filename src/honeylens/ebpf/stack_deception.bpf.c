// SPDX-License-Identifier: GPL-2.0
/*
 * stack_deception.bpf.c — make a decoy's TCP/IP stack look like the product it plays
 * ==================================================================================
 *
 * Two TC programs on the sensor's interface, sharing one map of per-port profiles:
 *
 *   ingress  On a SYN for a decoy port, blanks the TCP options the profile's product would
 *            not negotiate (timestamps for Windows; timestamps, SACK and window scaling for a
 *            PLC). The kernel then never negotiates them, so nothing has to be corrected for
 *            the rest of the connection.
 *
 *   egress   On every packet from a decoy port: the profile's TTL, and for profiles that ask
 *            for it an incrementing IP ID. On the SYN-ACK: the profile's window, the options
 *            in the profile's order, and the profile's window-scale value. On every later
 *            packet: the window re-expressed in that scale and held under the profile's
 *            ceiling.
 *
 * Before this program (ebpf_ttl_deception.c, loaded through BCC) only the TTL and the SYN-ACK
 * window changed. Measured 2026-12-03 from another sensor: every decoy port, whatever its
 * profile, answered `mss,sackOK,TS,nop,wscale 7` with IP ID 0 — a Windows TTL on a Linux
 * option layout, which is easier to tell from a real host than plain Linux is.
 *
 * What an advertised window may do: it may be SMALLER than what the kernel would accept,
 * never larger. Every rewrite below rounds down or clamps down.
 *
 * Checksums. Changing bytes of the TCP header needs the TCP checksum corrected by the same
 * amount, and nothing else: on transmit with checksum offload (CHECKSUM_PARTIAL) the helpers
 * leave the field alone because the device sums the final bytes; on receive with
 * CHECKSUM_COMPLETE the packet-wide sum is unchanged because the bytes and the checksum field
 * move in opposite directions. So: bpf_skb_store_bytes without BPF_F_RECOMPUTE_CSUM, and
 * bpf_l4_csum_replace without BPF_F_PSEUDO_HDR (none of these fields is in the pseudo-header).
 *
 * Built once into an ELF object (see containers/ebpf/build.sh) and loaded with `tc`; a sensor
 * needs neither BCC nor a compiler. Kernel 5.14+ (Rocky 9), libbpf-backed iproute2.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* ── profile ──────────────────────────────────────────────────────────────────────────── */

#define F_STRIP_TS   0x01 /* ingress: blank the timestamp option of a SYN */
#define F_STRIP_SACK 0x02 /* ingress: blank SACK-permitted */
#define F_STRIP_WS   0x04 /* ingress: blank window scale */
#define F_IPID       0x08 /* egress: incrementing, non-zero IP ID, counted per peer */
#define F_REORDER    0x10 /* egress: SYN-ACK options in the order below */

#define WSCALE_KEEP 255 /* leave the kernel's window scale as it is */

/* Must match the loader's struct (ebpf/stack_deception.py). 8 bytes, no padding. */
struct os_profile {
	__u8 ttl;          /* 0 = leave */
	__u8 flags;
	__u8 wscale;       /* scale to present in the SYN-ACK, or WSCALE_KEEP */
	__u8 reserved;
	__u16 syn_window;  /* window field of the SYN-ACK, host order; 0 = leave */
	__u16 max_window;  /* ceiling of the window field afterwards, host order; 0 = none */
};

struct flow_key {
	__u32 saddr; /* ours */
	__u32 daddr; /* the peer's */
	__u16 sport;
	__u16 dport;
};

struct flow_state {
	__u8 kernel_wscale; /* what the kernel negotiated and scales its windows by */
	__u8 shown_wscale;  /* what the SYN-ACK told the peer */
};

/* Maps are NOT pinned. `tc` loads the two programs separately, so each gets its own copy of
 * every map; the loader finds them through the program ids and fills both profile maps. A
 * pinned map would outlive an upgrade and hand the new program the old struct layout.
 *
 * Key: (IP protocol << 16) | port — a TCP decoy's port does not remap UDP on the same number. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct os_profile);
} hl_port_profiles SEC(".maps");

enum {
	ST_INSPECTED,   /* egress packets from a profiled port */
	ST_TTL,         /* TTL rewritten */
	ST_SYNACK,      /* SYN-ACK window or options rewritten */
	ST_ERRORS,      /* a helper refused */
	ST_SYN_BLANKED, /* ingress: options blanked in a SYN */
	ST_WINDOW,      /* a later window re-scaled or clamped */
	ST_IPID,        /* IP ID rewritten */
	ST_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} hl_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} hl_flows SEC(".maps");

/*
 * Flows whose SYN-ACK has gone out and whose handshake is not known to have completed.
 *
 * The scales are known when the SYN-ACK leaves, but an entry made then costs the sender one
 * packet: a SYN scan of 65,536 ports — a second of work — would fill an LRU map and evict the
 * entries of connections that are actually open, whose windows would then be shown in the
 * wrong scale. So the SYN-ACK only writes here, and the flow moves to `hl_flows` when the
 * first later packet of the connection leaves, which a bare SYN never causes. A flood now
 * churns this map and leaves established flows alone.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} hl_pending SEC(".maps");

/*
 * IP ID counters, one per peer address, each started at a random value.
 *
 * Not one counter for the host. A single global, incrementing IP ID is what old Windows
 * stacks had and it is exactly what an idle scan needs: anyone who can read the counter
 * (one SYN-ACK is enough) can tell how many packets the host sent to somebody else in
 * between, and so use the sensor as the "zombie" to port-scan a third party from our
 * address. Per peer, a reader only ever learns about packets sent to itself. That is also
 * what current Windows does, so the persona loses nothing.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);   /* the peer's IPv4 address */
	__type(value, __u32); /* last ID sent to it */
} hl_ipid SEC(".maps");

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&hl_stats, &idx);

	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

/* ── parsing ──────────────────────────────────────────────────────────────────────────── */

#define ETH_HLEN_ 14
#define TCP_MAX_OPT 40
/* Option buffers are 64 bytes, not 40: every index into them is masked with 0x3f, and the
 * verifier accepts a variable offset only when the mask alone proves it in bounds. Bytes
 * 40..63 stay zero in both the old and the new copy. */
#define OPT_BUF 64

/* The two copies of an options block live in a per-CPU map value, not on the stack: a map
 * value is initialised memory as far as the verifier is concerned, whatever the compiler did
 * with a `= {}`, and a masked index into it needs no further proof. A TC program is not
 * preempted by another on the same CPU, so one slot per CPU is enough. */
struct opt_scratch {
	__u8 old[OPT_BUF];
	__u8 new[OPT_BUF];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct opt_scratch);
} hl_scratch SEC(".maps");

static __always_inline struct opt_scratch *scratch(void)
{
	__u32 zero = 0;
	struct opt_scratch *sc = bpf_map_lookup_elem(&hl_scratch, &zero);

	if (sc)
		__builtin_memset(sc, 0, sizeof(*sc));
	return sc;
}

struct pkt {
	__u8 l4;         /* IPPROTO_TCP or IPPROTO_UDP */
	__u8 ttl;
	__u8 tcp_flags;  /* byte 13 of the TCP header */
	__u8 optlen;     /* TCP options, bytes: 0..40, a multiple of 4 */
	__u16 sport;     /* host order */
	__u16 dport;
	__u16 window;    /* network order, as in the packet */
	__u16 ip_id;     /* network order */
	__u32 saddr;
	__u32 daddr;
	__u32 l4_off;    /* offset of the TCP/UDP header from the start of the frame */
};

#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_ACK 0x10

/* 0 when this is an unfragmented IPv4 TCP or UDP packet and `p` is filled. */
static __always_inline int parse(struct __sk_buff *skb, struct pkt *p)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip;
	__u32 ihl;

	if ((void *)(eth + 1) > data_end)
		return -1;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return -1;
	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return -1;
	if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
		return -1;
	ihl = ip->ihl * 4;
	if (ihl < sizeof(*ip) || ihl > 60)
		return -1;
	/* Only the first fragment carries the L4 header. */
	if (ip->frag_off & bpf_htons(0x1FFF))
		return -1;

	p->l4 = ip->protocol;
	p->ttl = ip->ttl;
	p->ip_id = ip->id;
	p->saddr = ip->saddr;
	p->daddr = ip->daddr;
	p->l4_off = ETH_HLEN_ + ihl;
	p->optlen = 0;
	p->tcp_flags = 0;
	p->window = 0;

	if (ip->protocol == IPPROTO_TCP) {
		struct tcphdr *tcp = (void *)ip + ihl;
		__u32 doff;

		if ((void *)(tcp + 1) > data_end)
			return -1;
		p->sport = bpf_ntohs(tcp->source);
		p->dport = bpf_ntohs(tcp->dest);
		p->window = tcp->window;
		p->tcp_flags = ((__u8 *)tcp)[13];
		doff = tcp->doff * 4;
		if (doff < sizeof(*tcp) || doff > 60)
			return -1;
		p->optlen = doff - sizeof(*tcp);
	} else {
		struct udphdr *udp = (void *)ip + ihl;

		if ((void *)(udp + 1) > data_end)
			return -1;
		p->sport = bpf_ntohs(udp->source);
		p->dport = bpf_ntohs(udp->dest);
	}
	return 0;
}

#define OPT_EOL 0
#define OPT_NOP 1
#define OPT_MSS 2
#define OPT_WS 3
#define OPT_SACK_PERM 4
#define OPT_TS 8

/* Replace the options block of the packet with `new`, correcting the TCP checksum by the
 * difference to `old`. Both buffers are OPT_BUF long and equal beyond `optlen`. */
static __always_inline int put_options(struct __sk_buff *skb, struct pkt *p, __u8 *old, __u8 *new)
{
	__u32 opt_off = p->l4_off + sizeof(struct tcphdr);
	__u32 csum_off = p->l4_off + 16;
	__u32 len = p->optlen;
	__s64 diff;

	if (len < 4 || len > TCP_MAX_OPT)
		return -1;
	diff = bpf_csum_diff((__be32 *)old, OPT_BUF, (__be32 *)new, OPT_BUF, 0);
	if (diff < 0)
		return -1;
	if (bpf_skb_store_bytes(skb, opt_off, new, len, 0) < 0)
		return -1;
	if (bpf_l4_csum_replace(skb, csum_off, 0, diff, 0) < 0)
		return -1;
	return 0;
}

/* ── ingress: what the kernel is allowed to negotiate ─────────────────────────────────── */

SEC("tc/ingress")
int hl_stack_ingress(struct __sk_buff *skb)
{
	struct os_profile *prof;
	struct opt_scratch *sc;
	struct pkt p = {};
	__u8 *old, *new;
	__u32 key, len, i;
	int changed = 0;

	if (parse(skb, &p) < 0 || p.l4 != IPPROTO_TCP)
		return TC_ACT_OK;
	/* A SYN that opens a connection to us: SYN set, ACK and RST clear. */
	if ((p.tcp_flags & (TH_SYN | TH_ACK | TH_RST)) != TH_SYN)
		return TC_ACT_OK;

	key = ((__u32)IPPROTO_TCP << 16) | p.dport;
	prof = bpf_map_lookup_elem(&hl_port_profiles, &key);
	if (!prof || !(prof->flags & (F_STRIP_TS | F_STRIP_SACK | F_STRIP_WS)))
		return TC_ACT_OK;

	len = p.optlen;
	if (len < 4 || len > TCP_MAX_OPT)
		return TC_ACT_OK;
	sc = scratch();
	if (!sc)
		return TC_ACT_OK;
	old = sc->old;
	new = sc->new;
	if (bpf_skb_load_bytes(skb, p.l4_off + sizeof(struct tcphdr), old, len) < 0)
		return TC_ACT_OK;
	__builtin_memcpy(new, old, OPT_BUF);

	/* Walk the options; an option the profile would not send becomes NOPs of the same
	 * length, so nothing after it moves. A malformed block is left exactly as it came. */
	for (i = 0; i < TCP_MAX_OPT;) {
		__u8 kind, olen, strip = 0;

		if (i >= len)
			break;
		kind = new[i & 0x3f];
		if (kind == OPT_EOL)
			break;
		if (kind == OPT_NOP) {
			i++;
			continue;
		}
		if (i + 1 >= len || i + 1 >= TCP_MAX_OPT)
			break;
		olen = new[(i + 1) & 0x3f];
		if (olen < 2 || i + olen > len)
			break;
		if (kind == OPT_TS && olen == 10 && (prof->flags & F_STRIP_TS))
			strip = 1;
		else if (kind == OPT_SACK_PERM && olen == 2 && (prof->flags & F_STRIP_SACK))
			strip = 1;
		else if (kind == OPT_WS && olen == 3 && (prof->flags & F_STRIP_WS))
			strip = 1;
		if (strip) {
			/* One store per byte with a constant count per option kind: a loop bounded
			 * by `olen` is turned into a memset call, which BPF does not have. */
			new[i & 0x3f] = OPT_NOP;
			new[(i + 1) & 0x3f] = OPT_NOP;
			if (olen >= 3)
				new[(i + 2) & 0x3f] = OPT_NOP;
			if (olen == 10) {
				new[(i + 3) & 0x3f] = OPT_NOP;
				new[(i + 4) & 0x3f] = OPT_NOP;
				new[(i + 5) & 0x3f] = OPT_NOP;
				new[(i + 6) & 0x3f] = OPT_NOP;
				new[(i + 7) & 0x3f] = OPT_NOP;
				new[(i + 8) & 0x3f] = OPT_NOP;
				new[(i + 9) & 0x3f] = OPT_NOP;
			}
			changed = 1;
		}
		i += olen;
	}

	if (!changed)
		return TC_ACT_OK;
	if (put_options(skb, &p, old, new) < 0)
		stat_inc(ST_ERRORS);
	else
		stat_inc(ST_SYN_BLANKED);
	return TC_ACT_OK;
}

/* ── egress: what the peer is shown ───────────────────────────────────────────────────── */

/* The SYN-ACK's options, re-laid in the order a Windows host sends (MSS, NOP+WS, then
 * SACK-permitted, timestamps last) and with the profile's window-scale value.
 *
 * No general option parser here, on purpose. The block was written by this kernel, which
 * has exactly these layouts (net/ipv4/tcp_output.c, tcp_options_write):
 *
 *     MSS  [ SACK TS | NOP NOP TS | NOP NOP SACK ]  [ NOP WS ]
 *
 * so each is matched at its constant offset, and anything else is left untouched. A loop over
 * option kinds with a variable write position is what the verifier gave up on after a million
 * instructions; this is straight-line code. Every arrangement of the same options pads to the
 * same length, so the packet is never resized.
 *
 * Returns 1 when the block was rewritten, 0 when it was left alone, -1 on a helper error;
 * the kernel's own scale and the one shown to the peer come back through the pointers. */
#define TAIL_AT(base)                                                          \
	do {                                                                   \
		if (has_ts) {                                                  \
			if (has_sack) {                                        \
				new[(base)] = OPT_SACK_PERM;                   \
				new[(base) + 1] = 2;                           \
			}                                                      \
			new[(base) + 2] = OPT_TS;                              \
			new[(base) + 3] = 10;                                  \
			__builtin_memcpy(&new[(base) + 4], ts, 8);             \
		} else if (has_sack) {                                         \
			new[(base) + 2] = OPT_SACK_PERM;                       \
			new[(base) + 3] = 2;                                   \
		}                                                              \
	} while (0)

static __always_inline int rewrite_synack_options(struct __sk_buff *skb, struct pkt *p,
						  struct os_profile *prof, __u8 *kernel_ws,
						  __u8 *shown_ws)
{
	__u8 has_sack = 0, has_ts = 0, has_ws = 0, ws = 0, shown;
	struct opt_scratch *sc;
	__u32 len = p->optlen;
	__u32 expect = 4, ws_at = 0, i;
	__u8 ts[8] = {};
	__u8 *old, *new;

	if (len < 4 || len > TCP_MAX_OPT)
		return 0;
	sc = scratch();
	if (!sc)
		return 0;
	old = sc->old;
	new = sc->new;
	if (bpf_skb_load_bytes(skb, p->l4_off + sizeof(struct tcphdr), old, len) < 0)
		return -1;

	if (old[0] != OPT_MSS || old[1] != 4)
		return 0;
	if (old[6] == OPT_TS && old[7] == 10 &&
	    ((old[4] == OPT_SACK_PERM && old[5] == 2) || (old[4] == OPT_NOP && old[5] == OPT_NOP))) {
		has_ts = 1;
		has_sack = old[4] == OPT_SACK_PERM;
		__builtin_memcpy(ts, &old[8], 8);
		expect = 16;
	} else if (old[4] == OPT_NOP && old[5] == OPT_NOP && old[6] == OPT_SACK_PERM && old[7] == 2) {
		has_sack = 1;
		expect = 8;
	}
	/* NOP, WS, 3, shift — at 4, 8 or 16, whichever the part before it ended at. */
	if (expect == 4 && old[4] == OPT_NOP && old[5] == OPT_WS && old[6] == 3) {
		has_ws = 1;
		ws = old[7];
		ws_at = 7;
	} else if (expect == 8 && old[8] == OPT_NOP && old[9] == OPT_WS && old[10] == 3) {
		has_ws = 1;
		ws = old[11];
		ws_at = 11;
	} else if (expect == 16 && old[16] == OPT_NOP && old[17] == OPT_WS && old[18] == 3) {
		has_ws = 1;
		ws = old[19];
		ws_at = 19;
	}
	if (has_ws)
		expect += 4;
	if (expect != len)
		return 0; /* not a layout this kernel writes: leave it */

	shown = ws;
	if (has_ws && prof->wscale != WSCALE_KEEP && prof->wscale <= 14)
		shown = prof->wscale;
	*kernel_ws = has_ws ? ws : 0;
	*shown_ws = has_ws ? shown : 0;

	if (prof->flags & F_REORDER) {
		/* NOPs over the whole block first, a word at a time, then the options at their
		 * constant places. */
		for (i = 0; i < TCP_MAX_OPT / 4; i++) {
			if (i * 4 < len)
				*(__u32 *)&new[i * 4] = 0x01010101;
		}
		new[0] = OPT_MSS;
		new[1] = 4;
		new[2] = old[2];
		new[3] = old[3];
		if (has_ws) {
			new[5] = OPT_WS;
			new[6] = 3;
			new[7] = shown;
			TAIL_AT(8);
		} else {
			TAIL_AT(4);
		}
	} else {
		if (!has_ws || shown == ws)
			return 0;
		__builtin_memcpy(new, old, OPT_BUF);
		if (ws_at == 7)
			new[7] = shown;
		else if (ws_at == 11)
			new[11] = shown;
		else
			new[19] = shown;
	}

	if (put_options(skb, p, old, new) < 0)
		return -1;
	return 1;
}

static __always_inline int set_window(struct __sk_buff *skb, struct pkt *p, __u16 new_host)
{
	__u16 new_win = bpf_htons(new_host);

	if (new_win == p->window)
		return 0;
	if (bpf_l4_csum_replace(skb, p->l4_off + 16, p->window, new_win, 2) < 0)
		return -1;
	if (bpf_skb_store_bytes(skb, p->l4_off + 14, &new_win, 2, 0) < 0)
		return -1;
	p->window = new_win;
	return 1;
}

SEC("tc/egress")
int hl_stack_egress(struct __sk_buff *skb)
{
	struct os_profile *prof;
	struct pkt p = {};
	__u32 key;
	int ret;

	if (parse(skb, &p) < 0)
		return TC_ACT_OK;
	key = ((__u32)p.l4 << 16) | p.sport;
	prof = bpf_map_lookup_elem(&hl_port_profiles, &key);
	if (!prof)
		return TC_ACT_OK;
	stat_inc(ST_INSPECTED);

	/* TTL shares a 16-bit word with the protocol number; the IP checksum is corrected for
	 * the word. The TCP checksum does not cover the TTL. */
	if (prof->ttl && prof->ttl != p.ttl) {
		__u8 new_ttl = prof->ttl;
		__u16 old_word = bpf_htons(((__u16)p.ttl << 8) | p.l4);
		__u16 new_word = bpf_htons(((__u16)new_ttl << 8) | p.l4);

		if (bpf_l3_csum_replace(skb, ETH_HLEN_ + 10, old_word, new_word, 2) < 0 ||
		    bpf_skb_store_bytes(skb, ETH_HLEN_ + 8, &new_ttl, 1, 0) < 0) {
			stat_inc(ST_ERRORS);
			return TC_ACT_OK;
		}
		stat_inc(ST_TTL);
	}

	/* Linux sends ID 0 on a SYN-ACK with DF set; Windows counts up, per destination. */
	if (prof->flags & F_IPID) {
		__u32 peer = p.daddr;
		__u32 *ctr = bpf_map_lookup_elem(&hl_ipid, &peer);
		__u32 seed;

		if (!ctr) {
			seed = bpf_get_prandom_u32();
			bpf_map_update_elem(&hl_ipid, &peer, &seed, BPF_NOEXIST);
			ctr = bpf_map_lookup_elem(&hl_ipid, &peer);
		}
		if (ctr) {
			__u16 next = (__u16)(__sync_fetch_and_add(ctr, 1) + 1);
			__u16 new_id;

			if (next == 0)
				next = 1;
			new_id = bpf_htons(next);
			if (bpf_l3_csum_replace(skb, ETH_HLEN_ + 10, p.ip_id, new_id, 2) < 0 ||
			    bpf_skb_store_bytes(skb, ETH_HLEN_ + 4, &new_id, 2, 0) < 0) {
				stat_inc(ST_ERRORS);
				return TC_ACT_OK;
			}
			stat_inc(ST_IPID);
		}
	}

	if (p.l4 != IPPROTO_TCP)
		return TC_ACT_OK;

	if ((p.tcp_flags & (TH_SYN | TH_ACK)) == (TH_SYN | TH_ACK)) {
		__u8 kernel_ws = 0, shown_ws = 0;
		int touched = 0;

		ret = rewrite_synack_options(skb, &p, prof, &kernel_ws, &shown_ws);
		if (ret < 0) {
			stat_inc(ST_ERRORS);
			return TC_ACT_OK;
		}
		touched |= ret;
		if (ret > 0 && kernel_ws != shown_ws) {
			struct flow_key fk = {
				.saddr = p.saddr, .daddr = p.daddr, .sport = p.sport, .dport = p.dport,
			};
			struct flow_state fs = { .kernel_wscale = kernel_ws, .shown_wscale = shown_ws };

			bpf_map_update_elem(&hl_pending, &fk, &fs, BPF_ANY);
		}
		if (prof->syn_window) {
			ret = set_window(skb, &p, prof->syn_window);
			if (ret < 0) {
				stat_inc(ST_ERRORS);
				return TC_ACT_OK;
			}
			touched |= ret;
		}
		if (touched)
			stat_inc(ST_SYNACK);
		return TC_ACT_OK;
	}

	/* Every later packet: the window the kernel wrote is in ITS scale. Re-express it in the
	 * scale the peer was told, rounding down, and hold it under the profile's ceiling. */
	if (!(p.tcp_flags & TH_SYN)) {
		__u32 win = bpf_ntohs(p.window);
		__u32 shown = win;

		if (prof->wscale != WSCALE_KEEP) {
			struct flow_key fk = {
				.saddr = p.saddr, .daddr = p.daddr, .sport = p.sport, .dport = p.dport,
			};
			struct flow_state *fs = NULL;

			if (p.tcp_flags & TH_RST) {
				/* A reset ends the flow, and it is also what the kernel sends when a
				 * handshake did NOT go through (an ACK that acknowledges nothing).
				 * It has no SYN, so it used to count as "the first later packet" and
				 * moved a dead half-open entry into the established map — the one
				 * the pending map exists to protect. Forget the flow in both; a
				 * reset's own window means nothing and is left as written. */
				bpf_map_delete_elem(&hl_pending, &fk);
				bpf_map_delete_elem(&hl_flows, &fk);
			} else {
				fs = bpf_map_lookup_elem(&hl_flows, &fk);
				if (!fs) {
					/* First packet after the SYN-ACK: the handshake went through. */
					struct flow_state *pend = bpf_map_lookup_elem(&hl_pending, &fk);

					if (pend) {
						struct flow_state est = *pend;

						bpf_map_update_elem(&hl_flows, &fk, &est, BPF_ANY);
						bpf_map_delete_elem(&hl_pending, &fk);
						fs = bpf_map_lookup_elem(&hl_flows, &fk);
					}
				}
			}
			if (fs && fs->kernel_wscale <= 14 && fs->shown_wscale <= 14) {
				__u64 real = (__u64)win << fs->kernel_wscale;

				shown = real >> fs->shown_wscale;
				/* Rounding down must not turn an open window into a closed one. When the
				 * shown scale is coarser than the kernel's, a small real window (one unit
				 * of the kernel's scale) rounds to 0: the peer sees Zero Window and stops,
				 * while the kernel, which never closed its window, has no reason to send
				 * the update that would restart it. The smallest window the shown scale
				 * can express is the honest answer then. */
				if (win != 0 && shown == 0)
					shown = 1;
			}
		}
		if (shown > 65535)
			shown = 65535;
		if (prof->max_window && shown > prof->max_window)
			shown = prof->max_window;
		if (shown != win) {
			ret = set_window(skb, &p, (__u16)shown);
			if (ret < 0)
				stat_inc(ST_ERRORS);
			else if (ret > 0)
				stat_inc(ST_WINDOW);
		}
	}
	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
