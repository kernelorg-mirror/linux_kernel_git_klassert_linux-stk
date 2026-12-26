/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_ESP_H
#define _NET_ESP_H

#include <linux/byteorder/generic.h>
#include <linux/kconfig.h>
#include <linux/in.h>
#include <linux/skbuff.h>
#include <uapi/linux/ip.h>

struct xfrm_state;
struct xfrm_sub_state;
struct crypto_aead;

/* EESP uses an IV of 8 bytes. */
#define EESP_IV_SIZE	8

static inline struct ip_eesp_hdr *ip_eesp_hdr(const struct sk_buff *skb)
{
	return (struct ip_eesp_hdr *)skb_transport_header(skb);
}

static inline u8 eesp_udp_encap_proto(const struct sk_buff *skb)
{
	return (skb_transport_header(skb)[0] & IP_EESP_FLAG_ESP) ?
		IPPROTO_EESP : IPPROTO_ESP;
}

static inline __be16 eesp_encap_sport(__be16 sport, u16 session_id)
{
	/* The caller validated that the port range does not wrap. */
	return cpu_to_be16(be16_to_cpu(sport) + session_id);
}

struct eesp_info {
	struct	ip_eesp_hdr *eesph;
	__be64	seqno;
	int	tfclen;
	int	tailen;
	int	plen;
	int	clen;
	int	len;
	int	nfrags;
	__u8	proto;
	bool	inplace;
	u16	session_id;
	struct crypto_aead *aead;
};

#if IS_ENABLED(CONFIG_XFRM_EESP)
/*
 * Get the 64 bit sequence number from the EESP peer header. EESP
 * transmits the full sequence number on every packet, so the receiver
 * must use the value from the wire and must not derive the high part
 * from the local state (as it is done for ESP with ESN).
 *
 * This is a static inline to make it available to the xfrm input path
 * even if the EESP protocol is not built.
 */
static inline u64 eesp_parse_seq(struct sk_buff *skb)
{
	struct ip_eesp_peer_hdr *ph;

	ph = (struct ip_eesp_peer_hdr *)(skb_transport_header(skb) +
					 sizeof(struct ip_eesp_hdr));

	return ((u64)be32_to_cpu(ph->seq_hi) << 32) | be32_to_cpu(ph->seq_no);
}

static inline u16 eesp_parse_session_id(struct sk_buff *skb)
{
	return be16_to_cpu(ip_eesp_hdr(skb)->session_id);
}
#else
/*
 * Without CONFIG_XFRM_EESP there is no EESP protocol and no EESP state
 * can be created, so this is never called.
 */
static inline u64 eesp_parse_seq(struct sk_buff *skb)
{
	return 0;
}

static inline u16 eesp_parse_session_id(struct sk_buff *skb)
{
	return 0;
}
#endif

int eesp_output_head(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp);
int eesp_output_tail(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp);
int eesp_input_done2(struct sk_buff *skb, int err);
int eesp6_output_head(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp);
int eesp6_output_tail(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp);
int eesp6_input_done2(struct sk_buff *skb, int err);
int eesp_init_aead(struct xfrm_state *x, struct netlink_ext_ack *extack);
void eesp_destroy(struct xfrm_state *x);
int eesp_input(struct xfrm_state *x, struct sk_buff *skb);
int eesp_output(struct xfrm_state *x, struct sk_buff *skb);
struct crypto_aead *eesp_sub_state_aead(struct xfrm_state *x, u16 session_id);

#if IS_ENABLED(CONFIG_XFRM_EESP)
int eesp_sub_state_init(struct xfrm_state *x, struct xfrm_sub_state *sx);
void eesp_sub_state_destroy(struct xfrm_sub_state *sx);
#else
static inline int eesp_sub_state_init(struct xfrm_state *x,
				      struct xfrm_sub_state *sx)
{
	return 0;
}

static inline void eesp_sub_state_destroy(struct xfrm_sub_state *sx) { }
#endif

#endif
