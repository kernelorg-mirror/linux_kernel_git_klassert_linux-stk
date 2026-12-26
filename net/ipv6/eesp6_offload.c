// SPDX-License-Identifier: GPL-2.0-only
/*
 * IPV6 GSO/GRO offload support
 * Linux INET implementation
 *
 * Copyright (C) 2026 secunet Security Networks AG
 * Author: Steffen Klassert <steffen.klassert@secunet.com>
 *
 * EESP GRO/GSO support
 */

#include <linux/skbuff.h>
#include <linux/init.h>
#include <net/protocol.h>
#include <crypto/aead.h>
#include <linux/err.h>
#include <linux/module.h>
#include <net/gro.h>
#include <net/gso.h>
#include <net/ip.h>
#include <net/xfrm.h>
#include <net/eesp.h>
#include <linux/scatterlist.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/overflow.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#include <linux/icmpv6.h>
#include <net/udp.h>

static __u16 eesp6_nexthdr_eesp_offset(struct ipv6hdr *ipv6_hdr, int nhlen)
{
	int off = sizeof(struct ipv6hdr);
	struct ipv6_opt_hdr *exthdr;

	/* EESP or EESPINUDP */
	if (likely(ipv6_hdr->nexthdr == IPPROTO_EESP ||
		   ipv6_hdr->nexthdr == NEXTHDR_UDP))
		return offsetof(struct ipv6hdr, nexthdr);

	while (off < nhlen) {
		exthdr = (void *)ipv6_hdr + off;
		if (exthdr->nexthdr == IPPROTO_EESP)
			return off;

		off += ipv6_optlen(exthdr);
	}

	return 0;
}

static struct sk_buff *eesp6_gro_receive(struct list_head *head,
					 struct sk_buff *skb)
{
	int offset = skb_gro_offset(skb);
	struct xfrm_offload *xo;
	struct xfrm_state *x;
	int encap_type = 0;
	__be32 seq;
	__be32 spi;
	int nhoff;

	if (NAPI_GRO_CB(skb)->proto == IPPROTO_UDP)
		encap_type = UDP_ENCAP_ESPINUDP;

	skb_gro_frag0_invalidate(skb);
	if (!pskb_pull(skb, offset))
		return NULL;

	if (xfrm_parse_spi(skb, IPPROTO_EESP, &spi, &seq) != 0)
		goto out;

	xo = xfrm_offload(skb);
	if (!xo || !(xo->flags & CRYPTO_DONE)) {
		struct sec_path *sp = secpath_set(skb);

		if (!sp)
			goto out;

		if (sp->len == XFRM_MAX_DEPTH)
			goto out_reset;

		x = xfrm_input_state_lookup(dev_net(skb->dev), skb->mark,
					    (xfrm_address_t *)&ipv6_hdr(skb)->daddr,
					    spi, IPPROTO_EESP, AF_INET6);

		if (unlikely(x && x->dir && x->dir != XFRM_SA_DIR_IN)) {
			/* non-offload path will record the error and audit log */
			xfrm_state_put(x);
			x = NULL;
		}

		if (!x)
			goto out_reset;

		skb->mark = xfrm_smark_get(skb->mark, x);

		sp->xvec[sp->len++] = x;
		sp->olen++;

		xo = xfrm_offload(skb);
		if (!xo)
			goto out_reset;
	}

	xo->flags |= XFRM_GRO;

	nhoff = eesp6_nexthdr_eesp_offset(ipv6_hdr(skb), offset);
	if (!nhoff)
		goto out;

	IP6CB(skb)->nhoff = nhoff;
	XFRM_TUNNEL_SKB_CB(skb)->tunnel.ip6 = NULL;
	XFRM_SPI_SKB_CB(skb)->family = AF_INET6;
	XFRM_SPI_SKB_CB(skb)->daddroff = offsetof(struct ipv6hdr, daddr);
	XFRM_SPI_SKB_CB(skb)->seq = seq;

	/* We don't need to handle errors from xfrm_input, it does all
	 * the error handling and frees the resources on error.
	 */
	xfrm_input(skb, IPPROTO_EESP, spi, encap_type);

	return ERR_PTR(-EINPROGRESS);
out_reset:
	secpath_reset(skb);
out:
	skb_push(skb, offset);
	NAPI_GRO_CB(skb)->same_flow = 0;
	NAPI_GRO_CB(skb)->flush = 1;

	return NULL;
}

static void eesp6_gso_encap(struct xfrm_state *x, struct sk_buff *skb)
{
	struct ip_eesp_hdr *eesph;
	struct ip_eesp_peer_hdr *eesp_ph;
	struct ip_eesp_pyld_hdr *eesp_pyldh;
	struct ipv6hdr *iph = ipv6_hdr(skb);
	struct xfrm_offload *xo = xfrm_offload(skb);
	u8 proto = iph->nexthdr;

	skb_push(skb, -skb_network_offset(skb));

	if (x->outer_mode.encap == XFRM_MODE_TRANSPORT) {
		__be16 frag;

		ipv6_skip_exthdr(skb, sizeof(struct ipv6hdr), &proto, &frag);
	}

	eesph = ip_eesp_hdr(skb);
	*skb_mac_header(skb) = IPPROTO_EESP;

	eesph->flags = IP_EESP_FLAG_ESP | IP_EESP_VERSION_0;
	eesph->optlen = 0;
	eesph->session_id = cpu_to_be16(EESP_SKB_CB(skb)->session_id);
	eesph->spi = x->id.spi;

	eesp_ph = (void *)eesph + sizeof(struct ip_eesp_hdr);
	eesp_ph->seq_hi = cpu_to_be32(XFRM_SKB_CB(skb)->seq.output.hi);
	eesp_ph->seq_no = cpu_to_be32(XFRM_SKB_CB(skb)->seq.output.low);
	memcpy(&eesp_ph->iv, &eesp_ph->seq_hi, sizeof(eesp_ph->iv));

	if (x->props.mode != XFRM_MODE_TUNNEL) {
		eesp_pyldh = (void *)eesp_ph + sizeof(struct ip_eesp_peer_hdr);
		eesp_pyldh->zero = 0;
		eesp_pyldh->reserved1 = 0;
		eesp_pyldh->reserved2 = 0;
		eesp_pyldh->nexthdr = proto;
		eesp_pyldh->padlen = 0;
	}

	xo->proto = proto;
}

static struct sk_buff *xfrm6_tunnel_gso_segment(struct xfrm_state *x,
						struct sk_buff *skb,
						netdev_features_t features)
{
	struct xfrm_offload *xo = xfrm_offload(skb);
	const struct xfrm_mode *inner_mode = xfrm_ip2inner_mode(x, xo->proto);
	__be16 type = inner_mode->family == AF_INET ? htons(ETH_P_IP)
						    : htons(ETH_P_IPV6);

	return skb_eth_gso_segment(skb, features, type);
}

static struct sk_buff *xfrm6_transport_gso_segment(struct xfrm_state *x,
						   struct sk_buff *skb,
						   netdev_features_t features)
{
	const struct net_offload *ops;
	struct sk_buff *segs = ERR_PTR(-EINVAL);
	struct xfrm_offload *xo = xfrm_offload(skb);

	skb->transport_header += x->props.header_len;
	ops = rcu_dereference(inet6_offloads[xo->proto]);
	if (likely(ops && ops->callbacks.gso_segment))
		segs = ops->callbacks.gso_segment(skb, features);

	return segs;
}

static struct sk_buff *xfrm6_beet_gso_segment(struct xfrm_state *x,
					      struct sk_buff *skb,
					      netdev_features_t features)
{
	struct xfrm_offload *xo = xfrm_offload(skb);
	struct sk_buff *segs = ERR_PTR(-EINVAL);
	const struct net_offload *ops;
	u8 proto = xo->proto;

	skb->transport_header += x->props.header_len;

	if (x->sel.family != AF_INET6) {
		skb->transport_header -=
			(sizeof(struct ipv6hdr) - sizeof(struct iphdr));

		if (proto == IPPROTO_BEETPH) {
			struct ip_beet_phdr *ph =
				(struct ip_beet_phdr *)skb->data;

			skb->transport_header += ph->hdrlen * 8;
			proto = ph->nexthdr;
		} else {
			skb->transport_header -= IPV4_BEET_PHMAXLEN;
		}

		if (proto == IPPROTO_TCP)
			skb_shinfo(skb)->gso_type |= SKB_GSO_TCPV6;
	} else {
		__be16 frag;

		skb->transport_header +=
			ipv6_skip_exthdr(skb, 0, &proto, &frag);
	}

	if (proto == IPPROTO_IPIP)
		skb_shinfo(skb)->gso_type |= SKB_GSO_IPXIP6;

	__skb_pull(skb, skb_transport_offset(skb));
	ops = rcu_dereference(inet6_offloads[proto]);
	if (likely(ops && ops->callbacks.gso_segment))
		segs = ops->callbacks.gso_segment(skb, features);

	return segs;
}

static struct sk_buff *xfrm6_outer_mode_gso_segment(struct xfrm_state *x,
						    struct sk_buff *skb,
						    netdev_features_t features)
{
	switch (x->outer_mode.encap) {
	case XFRM_MODE_TUNNEL:
		return xfrm6_tunnel_gso_segment(x, skb, features);
	case XFRM_MODE_TRANSPORT:
		return xfrm6_transport_gso_segment(x, skb, features);
	case XFRM_MODE_BEET:
		return xfrm6_beet_gso_segment(x, skb, features);
	}

	return ERR_PTR(-EOPNOTSUPP);
}

static struct sk_buff *eesp6_gso_segment(struct sk_buff *skb,
					 netdev_features_t features)
{
	struct xfrm_state *x;
	struct ip_eesp_hdr *eesph;
	netdev_features_t eesp_features = features;
	struct xfrm_offload *xo = xfrm_offload(skb);
	struct sec_path *sp;
	int hlen;

	if (!xo)
		return ERR_PTR(-EINVAL);

	if (!(skb_shinfo(skb)->gso_type & SKB_GSO_ESP))
		return ERR_PTR(-EINVAL);

	sp = skb_sec_path(skb);
	x = sp->xvec[sp->len - 1];
	eesph = ip_eesp_hdr(skb);

	if (eesph->spi != x->id.spi)
		return ERR_PTR(-EINVAL);

	hlen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr);
	if (x->props.mode != XFRM_MODE_TUNNEL)
		hlen += sizeof(struct ip_eesp_pyld_hdr);

	if (!pskb_may_pull(skb, hlen))
		return ERR_PTR(-EINVAL);

	__skb_pull(skb, hlen);

	skb->encap_hdr_csum = 1;

	if (!(features & NETIF_F_HW_ESP) || x->xso.dev != skb->dev)
		eesp_features = features & ~(NETIF_F_SG | NETIF_F_CSUM_MASK |
					     NETIF_F_SCTP_CRC);
	else if (!(features & NETIF_F_HW_ESP_TX_CSUM))
		eesp_features = features & ~(NETIF_F_CSUM_MASK |
					     NETIF_F_SCTP_CRC);

	xo->flags |= XFRM_GSO_SEGMENT;

	return xfrm6_outer_mode_gso_segment(x, skb, eesp_features);
}

static int eesp6_input_tail(struct xfrm_state *x, struct sk_buff *skb)
{
	struct xfrm_offload *xo = xfrm_offload(skb);
	int hlen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr) +
		   (x->props.mode == XFRM_MODE_TUNNEL ? 0 :
		    sizeof(struct ip_eesp_pyld_hdr));

	if (!pskb_may_pull(skb, hlen))
		return -EINVAL;

	if (!(xo->flags & CRYPTO_DONE))
		skb->ip_summed = CHECKSUM_NONE;
	else
		skb_postpull_rcsum(skb, skb_network_header(skb),
				   skb_network_header_len(skb));

	return eesp_input_done2(skb, 0);
}

static int eesp6_xmit(struct xfrm_state *x, struct sk_buff *skb,
		      netdev_features_t features)
{
	int len;
	int err;
	int alen;
	int blksize;
	struct xfrm_offload *xo;
	struct ip_eesp_hdr *eesph;
	struct ip_eesp_peer_hdr *eesp_ph;
	struct ip_eesp_pyld_hdr *eesp_pyldh;
	struct crypto_aead *aead;
	struct eesp_info eesp;
	bool hw_offload = true;
	__u32 seq;
	int encap_type = 0;
	int pyld_hdrlen;
	u32 plen;

	eesp.inplace = true;

	xo = xfrm_offload(skb);

	if (!xo)
		return -EINVAL;

	eesp.session_id = EESP_SKB_CB(skb)->session_id;
	if (xo->flags & XFRM_GSO_SEGMENT)
		eesp.session_id = be16_to_cpu(ip_eesp_hdr(skb)->session_id);

	if (!(features & NETIF_F_HW_ESP) || x->xso.dev != skb->dev) {
		xo->flags |= CRYPTO_FALLBACK;
		hw_offload = false;
	}

	eesp.proto = xo->proto;
	eesp.aead = eesp_sub_state_aead(x, eesp.session_id);
	if (!eesp.aead)
		return -ENOENT;

	aead = eesp.aead;
	alen = crypto_aead_authsize(aead);

	pyld_hdrlen = 0;
	if (x->props.mode != XFRM_MODE_TUNNEL)
		pyld_hdrlen = sizeof(struct ip_eesp_pyld_hdr);

	if (check_add_overflow(skb->len, (u32)pyld_hdrlen, &plen))
		return -EMSGSIZE;

	blksize = ALIGN(crypto_aead_blocksize(aead), 4);
	eesp.clen = ALIGN(plen, blksize);
	eesp.plen = eesp.clen - plen;
	eesp.tailen = eesp.plen + alen;

	eesp.eesph = ip_eesp_hdr(skb);

	if (x->encap)
		encap_type = x->encap->encap_type;

	if (!hw_offload || !skb_is_gso(skb)) {
		eesp.nfrags = eesp_output_head(x, skb, &eesp);
		if (eesp.nfrags < 0)
			return eesp.nfrags;
	}

	seq = xo->seq.low;

	eesph = eesp.eesph;
	eesp_ph = (void *)eesph + sizeof(struct ip_eesp_hdr);

	eesph->flags = IP_EESP_FLAG_ESP | IP_EESP_VERSION_0;
	eesph->optlen = 0;
	eesph->session_id = cpu_to_be16(eesp.session_id);
	eesph->spi = x->id.spi;

	if (xo->flags & XFRM_GSO_SEGMENT) {
		eesp_ph->seq_no = cpu_to_be32(seq);
		eesp_ph->seq_hi = cpu_to_be32(xo->seq.hi);

		if (!skb_is_gso(skb))
			xo->seq.low++;
		else
			xo->seq.low += skb_shinfo(skb)->gso_segs;
	}

	if (xo->seq.low < seq)
		xo->seq.hi++;

	memcpy(&eesp_ph->iv, &eesp_ph->seq_hi, sizeof(eesp_ph->iv));

	if (x->props.mode != XFRM_MODE_TUNNEL) {
		eesp_pyldh = (void *)eesp_ph + sizeof(struct ip_eesp_peer_hdr);
		eesp_pyldh->zero = 0;
		eesp_pyldh->reserved1 = 0;
		eesp_pyldh->reserved2 = 0;
		eesp_pyldh->nexthdr = eesp.proto;
		eesp_pyldh->padlen = eesp.plen;
	}

	skb_push(skb, -skb_network_offset(skb));

	len = skb->len - sizeof(struct ipv6hdr);
	if (len > IPV6_MAXPLEN)
		len = 0;

	ipv6_hdr(skb)->payload_len = htons(len);

	if (hw_offload) {
		if (!skb_ext_add(skb, SKB_EXT_SEC_PATH))
			return -ENOMEM;

		xo = xfrm_offload(skb);
		if (!xo)
			return -EINVAL;

		xo->flags |= XFRM_XMIT;
		return 0;
	}

	err = eesp_output_tail(x, skb, &eesp);
	if (err)
		return err;

	secpath_reset(skb);

	if (skb_needs_linearize(skb, skb->dev->features) &&
	    __skb_linearize(skb))
		return -ENOMEM;
	return 0;
}

static const struct net_offload eesp6_offload = {
	.callbacks = {
		.gro_receive = eesp6_gro_receive,
		.gso_segment = eesp6_gso_segment,
	},
};

static const struct xfrm_type_offload eesp6_type_offload = {
	.owner		= THIS_MODULE,
	.proto		= IPPROTO_EESP,
	.input_tail	= eesp6_input_tail,
	.xmit		= eesp6_xmit,
	.encap		= eesp6_gso_encap,
};

static int __init eesp6_offload_init(void)
{
	if (xfrm_register_type_offload(&eesp6_type_offload, AF_INET6) < 0) {
		pr_info("%s: can't add xfrm type offload\n", __func__);
		return -EAGAIN;
	}

	return inet6_add_offload(&eesp6_offload, IPPROTO_EESP);
}

static void __exit eesp6_offload_exit(void)
{
	xfrm_unregister_type_offload(&eesp6_type_offload, AF_INET6);
	inet6_del_offload(&eesp6_offload, IPPROTO_EESP);
}

module_init(eesp6_offload_init);
module_exit(eesp6_offload_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Steffen Klassert <steffen.klassert@secunet.com>");
MODULE_ALIAS_XFRM_OFFLOAD_TYPE(AF_INET6, XFRM_PROTO_EESP);
MODULE_DESCRIPTION("IPV6 GSO/GRO offload support");
