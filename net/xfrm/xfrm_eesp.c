// SPDX-License-Identifier: GPL-2.0-only

#include <crypto/aead.h>
#include <crypto/authenc.h>
#include <crypto/hkdf.h>
#include <linux/err.h>
#include <linux/module.h>
#include <net/ip.h>
#include <net/xfrm.h>
#include <net/eesp.h>
#include <linux/scatterlist.h>
#include <linux/kernel.h>
#include <linux/overflow.h>
#include <linux/rtnetlink.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/in6.h>
#include <net/icmp.h>
#include <net/protocol.h>
#include <net/udp.h>
#include <net/tcp.h>
#include <net/espintcp.h>
#include <linux/skbuff_ref.h>

#include <linux/highmem.h>

struct eesp_sskdf_params {
	const char *hash_name;
	unsigned int key_size;
};

static const struct eesp_sskdf_params eesp_sskdf_params[__XFRM_EESP_SSKDF_MAX] = {
	[XFRM_EESP_SSKDF_HKDF_SHA2_256] = {
		.hash_name = "hmac(sha256)",
		.key_size = 32,
	},
	[XFRM_EESP_SSKDF_HKDF_SHA2_384] = {
		.hash_name = "hmac(sha384)",
		.key_size = 48,
	},
	[XFRM_EESP_SSKDF_HKDF_SHA2_512] = {
		.hash_name = "hmac(sha512)",
		.key_size = 64,
	},
};

static const struct eesp_sskdf_params *eesp_sskdf_get_params(u8 algo)
{
	if (algo == XFRM_EESP_SSKDF_NONE || algo >= ARRAY_SIZE(eesp_sskdf_params))
		return NULL;

	if (!eesp_sskdf_params[algo].hash_name)
		return NULL;

	return &eesp_sskdf_params[algo];
}

struct crypto_aead *eesp_sub_state_aead(struct xfrm_state *x, u16 session_id)
{
	struct crypto_aead *aead;
	struct xfrm_sub_state *sx;

	if (!x->sskdf.algo)
		return x->data;

	rcu_read_lock();
	sx = xfrm_sub_state_get(x, x->id.proto, session_id);
	aead = sx ? sx->aead : NULL;
	rcu_read_unlock();

	return aead;
}
EXPORT_SYMBOL_GPL(eesp_sub_state_aead);

/*
 * Allocate an AEAD request structure with extra space for SG and IV.
 *
 * For alignment considerations the IV is placed at the front, followed
 * by the request and finally the SG list.
 *
 * TODO: Use spare space in skb for this where possible.
 */
static void *eesp_alloc_tmp(struct crypto_aead *aead, int nfrags)
{
	unsigned int len;

	len = crypto_aead_ivsize(aead);

	if (len) {
		len += crypto_aead_alignmask(aead) &
		       ~(crypto_tfm_ctx_alignment() - 1);
		len = ALIGN(len, crypto_tfm_ctx_alignment());
	}

	len += sizeof(struct aead_request) + crypto_aead_reqsize(aead);
	len = ALIGN(len, __alignof__(struct scatterlist));

	len += sizeof(struct scatterlist) * nfrags;

	return kmalloc(len, GFP_ATOMIC);
}

static inline u8 *eesp_tmp_iv(struct crypto_aead *aead, void *tmp)
{
	return crypto_aead_ivsize(aead) ?
	       PTR_ALIGN((u8 *)tmp,
			 crypto_aead_alignmask(aead) + 1) : tmp;
}

static inline struct aead_request *eesp_tmp_req(struct crypto_aead *aead, u8 *iv)
{
	struct aead_request *req;

	req = (void *)PTR_ALIGN(iv + crypto_aead_ivsize(aead),
				crypto_tfm_ctx_alignment());
	aead_request_set_tfm(req, aead);
	return req;
}

static inline struct scatterlist *eesp_req_sg(struct crypto_aead *aead,
					      struct aead_request *req)
{
	return (void *)ALIGN((unsigned long)(req + 1) +
			     crypto_aead_reqsize(aead),
			     __alignof__(struct scatterlist));
}

static void eesp_ssg_unref(struct xfrm_state *x, void *tmp, struct sk_buff *skb,
			   bool already_unref)
{
	struct crypto_aead *aead = x->data;
	u8 *iv;
	struct aead_request *req;
	struct scatterlist *sg;

	iv = eesp_tmp_iv(aead, tmp);
	req = eesp_tmp_req(aead, iv);

	/* Unref skb_frag_pages in the src scatterlist if necessary.
	 * Skip the first sg which comes from skb->data.
	 */
	if (already_unref || req->src != req->dst) {
		struct scatterlist *src = already_unref ? eesp_req_sg(aead, req) : req->src;

		for (sg = sg_next(src); sg; sg = sg_next(sg))
			skb_netmem_unref(page_to_netmem(sg_page(sg)),
					 skb->pp_recycle);
	}
}

#ifdef CONFIG_INET_ESPINTCP
static int eesp_output_tcp_finish(struct xfrm_state *x, struct sk_buff *skb)
{
	struct sock *sk;
	int err;

	rcu_read_lock();

	sk = x->type->find_tcp_sk(x);
	err = PTR_ERR_OR_ZERO(sk);
	if (err) {
		kfree_skb(skb);
		goto out;
	}

	bh_lock_sock(sk);
	if (sock_owned_by_user(sk))
		err = espintcp_queue_out(sk, skb);
	else
		err = espintcp_push_skb(sk, skb);
	bh_unlock_sock(sk);

	sock_put(sk);

out:
	rcu_read_unlock();
	return err;
}

static int eesp_output_tcp_encap_cb(struct net *net, struct sock *sk,
				    struct sk_buff *skb)
{
	struct dst_entry *dst = skb_dst(skb);
	struct xfrm_state *x = dst->xfrm;

	return eesp_output_tcp_finish(x, skb);
}

static int eesp_output_tail_tcp(struct xfrm_state *x, struct sk_buff *skb)
{
	int err;

	local_bh_disable();
	err = xfrm_trans_queue_net(xs_net(x), skb, eesp_output_tcp_encap_cb);
	local_bh_enable();

	/* EINPROGRESS just happens to do the right thing.  It
	 * actually means that the skb has been consumed and
	 * isn't coming back.
	 */
	return err ?: -EINPROGRESS;
}
#else
static int eesp_output_tail_tcp(struct xfrm_state *x, struct sk_buff *skb)
{
	WARN_ON(1);
	return -EOPNOTSUPP;
}
#endif

static void eesp_output_done(void *data, int err)
{
	struct sk_buff *skb = data;
	struct xfrm_offload *xo = xfrm_offload(skb);
	void *tmp;
	struct xfrm_state *x;

	if (xo && (xo->flags & XFRM_DEV_RESUME)) {
		struct sec_path *sp = skb_sec_path(skb);

		x = sp->xvec[sp->len - 1];
	} else {
		x = skb_dst(skb)->xfrm;
	}

	tmp = EESP_SKB_CB(skb)->tmp;
	eesp_ssg_unref(x, tmp, skb, false);
	kfree(tmp);

	x->type->output_encap_csum(skb);

	if (xo && (xo->flags & XFRM_DEV_RESUME)) {
		if (err) {
			XFRM_INC_STATS(xs_net(x), LINUX_MIB_XFRMOUTSTATEPROTOERROR);
			kfree_skb(skb);
			return;
		}

		skb_push(skb, skb->data - skb_mac_header(skb));
		secpath_reset(skb);
		xfrm_dev_resume(skb);
	} else {
		if (!err &&
		    x->encap && x->encap->encap_type == TCP_ENCAP_ESPINTCP) {
			err = eesp_output_tail_tcp(x, skb);
			if (err != -EINPROGRESS)
				kfree_skb(skb);
		} else {
			xfrm_output_resume(skb_to_full_sk(skb), skb, err);
		}
	}
}

static void eesp_output_done_esn(void *data, int err)
{
	eesp_output_done(data, err);
}

static struct ip_eesp_hdr *eesp_output_udp_encap(struct xfrm_state *x,
						 struct sk_buff *skb,
						    int encap_type,
						    struct eesp_info *eesp,
						    __be16 sport,
						    __be16 dport)
{
	struct udphdr *uh;
	unsigned int len;
	struct xfrm_offload *xo = xfrm_offload(skb);

	len = skb->len + eesp->tailen - skb_transport_offset(skb);
	if (len > U16_MAX)
		return ERR_PTR(-EMSGSIZE);

	uh = (struct udphdr *)eesp->eesph;
	uh->source = sport;
	uh->dest = dport;
	uh->len = htons(len);
	uh->check = 0;

	/* For IPv4 ESP with UDP encapsulation, if xo is not null, the skb is in the crypto offload
	 * data path, which means that esp_output_udp_encap is called outside of the XFRM stack.
	 * In this case, the mac header doesn't point to the IPv4 protocol field, so don't set it.
	 * The IPv6 mac header is not used to store the protocol, so the marker can always be
	 * set there. This is required because the IPv6 UDP checksum is mandatory and it is
	 * only calculated if the marker is set.
	 */
	if (!xo || encap_type != UDP_ENCAP_ESPINUDP ||
	    x->props.family != AF_INET)
		*skb_mac_header(skb) = IPPROTO_UDP;

	return (struct ip_eesp_hdr *)(uh + 1);
}

#ifdef CONFIG_INET_ESPINTCP
static struct ip_eesp_hdr *eesp_output_tcp_encap(struct xfrm_state *x,
						 struct sk_buff *skb,
						 struct eesp_info *eesp)
{
	__be16 *lenp = (void *)eesp->eesph;
	struct ip_eesp_hdr *eesph;
	unsigned int len;
	struct sock *sk;

	len = skb->len + eesp->tailen - skb_transport_offset(skb);
	if (len > U16_MAX)
		return ERR_PTR(-EMSGSIZE);

	rcu_read_lock();
	sk = x->type->find_tcp_sk(x);
	rcu_read_unlock();

	if (IS_ERR(sk))
		return ERR_CAST(sk);

	sock_put(sk);

	*lenp = htons(len);
	eesph = (struct ip_eesp_hdr *)(lenp + 1);

	return eesph;
}
#else
static struct ip_eesp_hdr *eesp_output_tcp_encap(struct xfrm_state *x,
						 struct sk_buff *skb,
						 struct eesp_info *esp)
{
	return ERR_PTR(-EOPNOTSUPP);
}
#endif

static int eesp_output_encap(struct xfrm_state *x, struct sk_buff *skb,
			     struct eesp_info *eesp)
{
	struct xfrm_encap_tmpl *encap = x->encap;
	struct ip_eesp_hdr *eesph;
	__be16 sport, dport;
	unsigned int seq;
	int encap_type;

	eesph = ERR_PTR(-EOPNOTSUPP);

	do {
		seq = read_seqbegin(&x->slock);
		sport = encap->encap_sport;
		dport = encap->encap_dport;
		encap_type = encap->encap_type;
	} while (read_seqretry(&x->slock, seq));

	switch (encap_type) {
	default:
	case UDP_ENCAP_ESPINUDP:
		if (x->subsa.max && eesp->session_id)
			sport = eesp_encap_sport(sport, eesp->session_id);
		eesph = eesp_output_udp_encap(x, skb, encap_type, eesp, sport, dport);
		break;
	case TCP_ENCAP_ESPINTCP:
		eesph = eesp_output_tcp_encap(x, skb, eesp);
		break;
	}

	if (IS_ERR(eesph))
		return PTR_ERR(eesph);

	eesp->eesph = eesph;

	return 0;
}

int eesp_output_head(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp)
{
	u8 *tail;
	int nfrags;
	int eesph_offset;
	struct page *page;
	struct sk_buff *trailer;
	int tailen = eesp->tailen;

	/* this is non-NULL only with TCP/UDP Encapsulation */
	if (x->encap) {
		int err = eesp_output_encap(x, skb, eesp);

		if (err < 0)
			return err;
	}

	if (ALIGN(tailen, L1_CACHE_BYTES) > PAGE_SIZE ||
	    ALIGN(skb->data_len, L1_CACHE_BYTES) > PAGE_SIZE)
		goto cow;

	if (!skb_cloned(skb)) {
		if (tailen <= skb_tailroom(skb)) {
			nfrags = 1;
			trailer = skb;
			tail = skb_tail_pointer(trailer);

			goto skip_cow;
		} else if ((skb_shinfo(skb)->nr_frags < MAX_SKB_FRAGS) &&
			   !skb_has_frag_list(skb)) {
			int allocsize;
			struct sock *sk = skb->sk;
			struct xfrm_sub_state *sx;
			struct page_frag *pfrag;

			eesp->inplace = false;

			allocsize = ALIGN(tailen, L1_CACHE_BYTES);

			sx = xfrm_sub_state_lock_bh(x, x->id.proto,
						    eesp->session_id);
			if (!sx) {
				return -ENOENT;
			}
			pfrag = &sx->xfrag;

			if (unlikely(!skb_page_frag_refill(allocsize, pfrag, GFP_ATOMIC))) {
				xfrm_sub_state_unlock_bh(sx);
				goto cow;
			}

			page = pfrag->page;
			get_page(page);

			tail = page_address(page) + pfrag->offset;

			/* Fill padding... */
			memset(tail, 0, eesp->plen);

			nfrags = skb_shinfo(skb)->nr_frags;

			__skb_fill_page_desc(skb, nfrags, page, pfrag->offset,
					     tailen);
			skb_shinfo(skb)->nr_frags = ++nfrags;

			pfrag->offset = pfrag->offset + allocsize;

			xfrm_sub_state_unlock_bh(sx);

			nfrags++;

			skb_len_add(skb, tailen);
			if (sk && sk_fullsock(sk))
				refcount_add(tailen, &sk->sk_wmem_alloc);

			goto out;
		}
	}

cow:
	eesph_offset = (unsigned char *)eesp->eesph - skb_transport_header(skb);

	nfrags = skb_cow_data(skb, tailen, &trailer);
	if (nfrags < 0)
		goto out;
	tail = skb_tail_pointer(trailer);
	eesp->eesph = (struct ip_eesp_hdr *)(skb_transport_header(skb) + eesph_offset);

skip_cow:
	/* Fill padding... */
	memset(tail, 0, eesp->plen);
	pskb_put(skb, trailer, tailen);

out:
	return nfrags;
}
EXPORT_SYMBOL_GPL(eesp_output_head);

int eesp_output_tail(struct xfrm_state *x, struct sk_buff *skb, struct eesp_info *eesp)
{
	u8 *iv;
	int alen;
	void *tmp;
	int ivlen;
	int assoclen;
	struct page *page;
	struct ip_eesp_peer_hdr *eesp_ph;
	struct ip_eesp_hdr *eesph;
	struct crypto_aead *aead;
	struct aead_request *req;
	struct scatterlist *sg, *dsg;
	int err = -ENOMEM;

	aead = eesp->aead;
	ivlen = crypto_aead_ivsize(aead);
	assoclen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr) - ivlen;

	alen = crypto_aead_authsize(aead);

	tmp = eesp_alloc_tmp(aead, eesp->nfrags + 2);
	if (!tmp)
		goto error;

	iv = eesp_tmp_iv(aead, tmp);
	req = eesp_tmp_req(aead, iv);
	sg = eesp_req_sg(aead, req);

	if (eesp->inplace)
		dsg = sg;
	else
		dsg = &sg[eesp->nfrags];

	eesph = eesp->eesph;
	eesp_ph = (struct ip_eesp_peer_hdr *)((void *)eesph + sizeof(struct ip_eesp_hdr));

	sg_init_table(sg, eesp->nfrags);
	err = skb_to_sgvec(skb, sg,
			   (unsigned char *)eesph - skb->data,
			   assoclen + ivlen + eesp->clen + alen);
	if (unlikely(err < 0))
		goto error_free;

	if (!eesp->inplace) {
		int allocsize;
		struct xfrm_sub_state *sx;
		struct page_frag *pfrag;

		allocsize = ALIGN(skb->data_len, L1_CACHE_BYTES);

		sx = xfrm_sub_state_lock_bh(x, x->id.proto,
					    eesp->session_id);
		if (!sx) {
			err = -ENOENT;
			goto error_free;
		}
		pfrag = &sx->xfrag;

		if (unlikely(!skb_page_frag_refill(allocsize, pfrag, GFP_ATOMIC))) {
			xfrm_sub_state_unlock_bh(sx);
			goto error_free;
		}

		skb_shinfo(skb)->nr_frags = 1;

		page = pfrag->page;
		get_page(page);
		/* replace page frags in skb with new page */
		__skb_fill_page_desc(skb, 0, page, pfrag->offset, skb->data_len);
		pfrag->offset = pfrag->offset + allocsize;
		xfrm_sub_state_unlock_bh(sx);

		sg_init_table(dsg, skb_shinfo(skb)->nr_frags + 1);
		err = skb_to_sgvec(skb, dsg,
				   (unsigned char *)eesph - skb->data,
				   assoclen + ivlen + eesp->clen + alen);
		if (unlikely(err < 0)) {
			eesp_ssg_unref(x, tmp, skb, true);
			goto error_free;
		}
	}

	aead_request_set_callback(req, 0, eesp_output_done_esn, skb);
	aead_request_set_crypt(req, sg, dsg, ivlen + eesp->clen, iv);
	aead_request_set_ad(req, assoclen);

	memset(iv, 0, ivlen);
	memcpy(iv + ivlen - min(ivlen, 8), (u8 *)&eesp_ph->iv + 8 - min(ivlen, 8),
	       min(ivlen, 8));

	EESP_SKB_CB(skb)->tmp = tmp;
	err = crypto_aead_encrypt(req);

	switch (err) {
	case -EINPROGRESS:
		goto error;

	case -ENOSPC:
		err = NET_XMIT_DROP;
		break;

	case 0:
		x->type->output_encap_csum(skb);
	}

	if (sg != dsg)
		eesp_ssg_unref(x, tmp, skb, false);

	if (!err && x->encap && x->encap->encap_type == TCP_ENCAP_ESPINTCP)
		err = eesp_output_tail_tcp(x, skb);

error_free:
	kfree(tmp);
error:
	return err;
}
EXPORT_SYMBOL_GPL(eesp_output_tail);

int eesp_output(struct xfrm_state *x, struct sk_buff *skb)
{
	int alen;
	int blksize;
	int pyld_hdrlen;
	u32 len;
	struct ip_eesp_pyld_hdr *eesp_pyldh;
	struct ip_eesp_peer_hdr *eesp_ph;
	struct ip_eesp_hdr *eesph;
	struct crypto_aead *aead;
	struct eesp_info eesp;

	eesp.inplace = true;
	eesp.session_id = EESP_SKB_CB(skb)->session_id;

	eesp.aead = eesp_sub_state_aead(x, eesp.session_id);
	if (!eesp.aead)
		return -ENOENT;

	eesp.proto = *skb_mac_header(skb);
	*skb_mac_header(skb) = IPPROTO_EESP;

	/* skb is pure payload to encrypt */

	aead = eesp.aead;
	alen = crypto_aead_authsize(aead);

	pyld_hdrlen = 0;
	if (x->props.mode != XFRM_MODE_TUNNEL)
		pyld_hdrlen = sizeof(struct ip_eesp_pyld_hdr);

	if (check_add_overflow(skb->len, (u32)pyld_hdrlen, &len))
		return -EMSGSIZE;

	blksize = ALIGN(crypto_aead_blocksize(aead), 4);
	eesp.clen = ALIGN(len, blksize);
	eesp.plen = eesp.clen - len;
	eesp.tailen = eesp.plen + alen;

	eesp.eesph = ip_eesp_hdr(skb);

	eesp.nfrags = eesp_output_head(x, skb, &eesp);
	if (eesp.nfrags < 0)
		return eesp.nfrags;

	eesph = eesp.eesph;
	eesp_ph = (void *)eesph + sizeof(struct ip_eesp_hdr);

	/* EESP base header */
	eesph->flags = IP_EESP_FLAG_ESP | IP_EESP_VERSION_0;
	eesph->optlen = 0;
	eesph->session_id = cpu_to_be16(eesp.session_id);
	eesph->spi = x->id.spi;

	/* EESP peer header */
	eesp_ph->seq_no = cpu_to_be32(XFRM_SKB_CB(skb)->seq.output.low);
	eesp_ph->seq_hi = cpu_to_be32(XFRM_SKB_CB(skb)->seq.output.hi);

	/*
	 * The IV is the 64 bit sequence number (implicit initialization
	 * vector). The crypto layer derives the AEAD IV from it.
	 */
	memcpy(&eesp_ph->iv, &eesp_ph->seq_hi, sizeof(eesp_ph->iv));

	if (x->props.mode != XFRM_MODE_TUNNEL) {
		/* EESP payload header */
		eesp_pyldh = (void *)eesp_ph + sizeof(struct ip_eesp_peer_hdr);

		eesp_pyldh->zero = 0;
		eesp_pyldh->reserved1 = 0;
		eesp_pyldh->reserved2 = 0;
		eesp_pyldh->nexthdr = eesp.proto;
		eesp_pyldh->padlen = eesp.plen;
	}

	skb_push(skb, -skb_network_offset(skb));

	return eesp_output_tail(x, skb, &eesp);
}
EXPORT_SYMBOL_GPL(eesp_output);

static inline int eesp_remove_trailer(struct sk_buff *skb)
{
	struct xfrm_state *x = xfrm_input_state(skb);
	struct crypto_aead *aead = x->data;
	struct ip_eesp_pyld_hdr *eesp_pyldh;
	struct ip_eesp_hdr *eesph;
	struct ip_version *ipv;
	int alen, hlen, elen;
	int padlen, trimlen;
	__wsum csumdiff;
	u8 nexthdr;
	u8 version;
	int ret = -EINVAL;

	alen = crypto_aead_authsize(aead);
	hlen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr);
	elen = skb->len - hlen;

	/* The encrypted data must at least contain the authentication tag. */
	if (elen <= alen)
		return -EINVAL;

	eesph = ip_eesp_hdr(skb);

	if (x->props.mode == XFRM_MODE_TUNNEL) {
		int inner_len;

		/* The inner header is only present in the encrypted data. */
		if (elen - alen < sizeof(struct ip_version))
			return -EINVAL;

		ipv = (void *)eesph + hlen;

		version = ipv->version;

		if (version == 4) {
			const struct iphdr *iph = (void *)ipv;

			if (elen - alen < sizeof(*iph))
				return -EINVAL;

			inner_len = ntohs(iph->tot_len);
			nexthdr = IPPROTO_IPIP;
		} else if (version == 6) {
			const struct ipv6hdr *ip6h;

			if (elen - alen < sizeof(*ip6h))
				return -EINVAL;

			if (!pskb_may_pull(skb, hlen + sizeof(*ip6h)))
				return -EINVAL;

			eesph = ip_eesp_hdr(skb);
			ip6h = (void *)eesph + hlen;
			inner_len = ntohs(ip6h->payload_len) + sizeof(*ip6h);
			nexthdr = IPPROTO_IPV6;
		} else {
			goto out;
		}

		if (!inner_len || inner_len > elen - alen)
			goto out;

		padlen = elen - alen - inner_len;
	} else {
		/* The payload info header is the first part of the encrypted data. */
		if (elen - alen < sizeof(struct ip_eesp_pyld_hdr))
			goto out;

		eesp_pyldh = (void *)eesph + hlen;

		padlen = eesp_pyldh->padlen;
		nexthdr = eesp_pyldh->nexthdr;

		/* The zero and reserved fields must be zero. */
		if (eesp_pyldh->zero || eesp_pyldh->reserved1 ||
		    eesp_pyldh->reserved2)
			goto out;
	}

	if (padlen + alen >= elen) {
		net_dbg_ratelimited("ipsec eesp packet is garbage padlen=%d, elen=%d\n",
				    padlen, elen - alen);
		goto out;
	}

	trimlen = alen + padlen;
	if (skb->ip_summed == CHECKSUM_COMPLETE) {
		csumdiff = skb_checksum(skb, skb->len - trimlen, trimlen, 0);
		skb->csum = csum_block_sub(skb->csum, csumdiff,
					   skb->len - trimlen);
	}
	ret = pskb_trim(skb, skb->len - trimlen);
	if (unlikely(ret))
		return ret;

	ret = nexthdr;

out:
	return ret;
}

int eesp_input_done2(struct sk_buff *skb, int err)
{
	struct xfrm_state *x = xfrm_input_state(skb);
	struct xfrm_offload *xo = xfrm_offload(skb);
	u16 session_id = eesp_parse_session_id(skb);
	/* Tunnel mode uses optimized format: no payload info header.
	 * Transport/BEET mode uses full format with payload info header.
	 */
	int hlen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr) +
		   (x->props.mode == XFRM_MODE_TUNNEL ? 0 : sizeof(struct ip_eesp_pyld_hdr));
	int hdr_len = skb_network_header_len(skb);
	int nexthdr;

	if (!xo || !(xo->flags & CRYPTO_DONE))
		kfree(EESP_SKB_CB(skb)->tmp);
	EESP_SKB_CB(skb)->session_id = session_id;

	if (unlikely(err))
		goto out;

	err = eesp_remove_trailer(skb);
	if (unlikely(err < 0))
		goto out;

	nexthdr = err;

	if (x->encap) {
		err = x->type->input_encap(skb, x);
		if (unlikely(err))
			goto out;

		/* XXX: Is this correct, check esp46 merge! */
		switch (x->encap->encap_type) {
		case TCP_ENCAP_ESPINTCP:
			/* The RFC 8229 length prefix is part of the
			 * transport header too.
			 */
			hdr_len -= sizeof(struct tcphdr) + 2;
			break;
		case UDP_ENCAP_ESPINUDP:
			hdr_len -= sizeof(struct udphdr);
			break;
		}
	}

	skb_pull_rcsum(skb, hlen);
	if (x->props.mode == XFRM_MODE_TUNNEL ||
	    x->props.mode == XFRM_MODE_IPTFS)
		skb_reset_transport_header(skb);
	else
		skb_set_transport_header(skb, -hdr_len);

	/* RFC4303: Drop dummy packets without any error */
	if (nexthdr == IPPROTO_NONE)
		err = -EINVAL;
	else
		err = nexthdr;

out:
	return err;
}
EXPORT_SYMBOL_GPL(eesp_input_done2);

static void eesp_input_done(void *data, int err)
{
	struct sk_buff *skb = data;

	xfrm_input_resume(skb, eesp_input_done2(skb, err));
}

static void eesp_input_done_esn(void *data, int err)
{
	eesp_input_done(data, err);
}

/*
 * Note: detecting truncated vs. non-truncated authentication data is very
 * expensive, so we only support truncated data, which is the recommended
 * and common case.
 */
int eesp_input(struct xfrm_state *x, struct sk_buff *skb)
{
	struct crypto_aead *aead = x->data;
	struct aead_request *req;
	struct sk_buff *trailer;
	struct ip_eesp_hdr *eesph;
	int ivlen, alen;
	int hlen = sizeof(struct ip_eesp_hdr) + sizeof(struct ip_eesp_peer_hdr);
	int elen = skb->len - hlen;
	int nfrags;
	int assoclen;
	void *tmp;
	u8 *iv;
	struct scatterlist *sg;
	int err = -EINVAL;

	/* The payload info header is not present in the optimized packet format. */
	if (!pskb_may_pull(skb, hlen +
			   (x->props.mode == XFRM_MODE_TUNNEL ? 0 :
			    sizeof(struct ip_eesp_pyld_hdr))))
		goto out;

	/* The optimized tunnel format is parsed from the inner header.  Pull
	 * at least an IPv4 header so it is linear when we look at it after
	 * the decryption.  The IPv6 case is pulled in eesp_remove_trailer().
	 */
	if (x->props.mode == XFRM_MODE_TUNNEL &&
	    !pskb_may_pull(skb, hlen + sizeof(struct iphdr)))
		goto out;

	/*
	 * The version must be 0 and the reserved bits must be zero, other
	 * packets have to be dropped.  The ESP compatibility bit is not
	 * checked, it may be cleared for ESP-in-UDP SAs.
	 */
	eesph = ip_eesp_hdr(skb);
	if (eesph->flags & IP_EESP_RESERVED ||
	    (eesph->flags & IP_EESP_VERSION_MASK) != IP_EESP_VERSION_0)
		goto out;

	aead = eesp_sub_state_aead(x, be16_to_cpu(eesph->session_id));
	if (!aead) {
		err = -ENOENT;
		goto out;
	}

	ivlen = crypto_aead_ivsize(aead);
	alen = crypto_aead_authsize(aead);

	/* The encrypted data must at least contain the authentication tag. */
	if (elen <= alen)
		goto out;

	assoclen = hlen - ivlen;

	if (!skb_cloned(skb)) {
		if (!skb_is_nonlinear(skb)) {
			nfrags = 1;

			goto skip_cow;
		} else if (!skb_has_frag_list(skb) &&
			   !skb_has_shared_frag(skb)) {
			nfrags = skb_shinfo(skb)->nr_frags;
			nfrags++;

			goto skip_cow;
		}
	}

	err = skb_cow_data(skb, 0, &trailer);
	if (err < 0)
		goto out;

	nfrags = err;

skip_cow:
	err = -ENOMEM;
	tmp = eesp_alloc_tmp(aead, nfrags);
	if (!tmp)
		goto out;

	EESP_SKB_CB(skb)->tmp = tmp;
	iv = eesp_tmp_iv(aead, tmp);
	req = eesp_tmp_req(aead, iv);
	sg = eesp_req_sg(aead, req);

	sg_init_table(sg, nfrags);
	err = skb_to_sgvec(skb, sg, 0, skb->len);
	if (unlikely(err < 0)) {
		kfree(tmp);
		goto out;
	}

	skb->ip_summed = CHECKSUM_NONE;

	aead_request_set_callback(req, 0, eesp_input_done_esn, skb);
	aead_request_set_crypt(req, sg, sg, elen + ivlen, iv);
	aead_request_set_ad(req, assoclen);

	err = crypto_aead_decrypt(req);
	if (err == -EINPROGRESS)
		goto out;

	err = eesp_input_done2(skb, err);

out:
	return err;
}
EXPORT_SYMBOL_GPL(eesp_input);

void eesp_destroy(struct xfrm_state *x)
{
	struct crypto_aead *aead = x->data;

	if (!aead)
		return;

	crypto_free_aead(aead);
}
EXPORT_SYMBOL_GPL(eesp_destroy);

int eesp_init_aead(struct xfrm_state *x, struct netlink_ext_ack *extack)
{
	char aead_name[CRYPTO_MAX_ALG_NAME];
	struct crypto_aead *aead;
	int err;

	if (!x->geniv) {
		NL_SET_ERR_MSG(extack, "EESP: invalid AEAD algorithm");
		return -EINVAL;
	}

	if (snprintf(aead_name, CRYPTO_MAX_ALG_NAME, "%s(%s)",
		     x->geniv, x->aead->alg_name) >= CRYPTO_MAX_ALG_NAME) {
		NL_SET_ERR_MSG(extack, "Algorithm name is too long");
		return -ENAMETOOLONG;
	}

	if (!x->aead->alg_key_len) {
		NL_SET_ERR_MSG(extack, "EESP: invalid key length");
		return -EINVAL;
	}

	if (x->aead->alg_icv_len % 8) {
		NL_SET_ERR_MSG(extack, "EESP: invalid ICV length");
		return -EINVAL;
	}

	if (x->sskdf.algo) {
		const struct eesp_sskdf_params *params;

		params = eesp_sskdf_get_params(x->sskdf.algo);
		if (!params) {
			NL_SET_ERR_MSG(extack, "EESP: unsupported SSKDF algorithm");
			return -EINVAL;
		}

		if (x->aead->alg_key_len != params->key_size * 8) {
			NL_SET_ERR_MSG(extack,
				       "EESP: invalid SSKDF root key length");
			return -EINVAL;
		}

		if (!x->sskdf.key_len ||
		    x->sskdf.key_len > 255 * params->key_size) {
			NL_SET_ERR_MSG(extack,
				       "EESP: invalid SSKDF key length");
			return -EINVAL;
		}
	}

	aead = crypto_alloc_aead(aead_name, 0, 0);
	err = PTR_ERR(aead);
	if (IS_ERR(aead))
		goto error;

	x->data = aead;

	/* The EESP associated data layout depends on the IV size. */
	if (crypto_aead_ivsize(aead) != EESP_IV_SIZE) {
		NL_SET_ERR_MSG(extack, "EESP: unsupported IV size");
		err = -EINVAL;
		goto error_free;
	}

	if (!x->sskdf.algo) {
		err = crypto_aead_setkey(aead, x->aead->alg_key,
					 (x->aead->alg_key_len + 7) / 8);
		if (err)
			goto error_free;
	}

	err = crypto_aead_setauthsize(aead, x->aead->alg_icv_len / 8);
	if (err)
		goto error_free;

	return 0;

error_free:
	crypto_free_aead(aead);
	x->data = NULL;
error:
	NL_SET_ERR_MSG(extack, "Kernel was unable to initialize cryptographic operations");
	return err;
}
EXPORT_SYMBOL_GPL(eesp_init_aead);

int eesp_sub_state_init(struct xfrm_state *x, struct xfrm_sub_state *sx)
{
	const struct eesp_sskdf_params *params;
	struct crypto_aead *aead;
	struct crypto_shash *hmac;
	char aead_name[CRYPTO_MAX_ALG_NAME];
	struct kvec info;
	__be16 session_id;
	int err;
	u8 *key;

	if (!x->sskdf.algo)
		return 0;

	if (!x->aead || !x->geniv)
		return -EINVAL;

	params = eesp_sskdf_get_params(x->sskdf.algo);
	if (!params)
		return -EINVAL;

	if (snprintf(aead_name, CRYPTO_MAX_ALG_NAME, "%s(%s)",
		     x->geniv, x->aead->alg_name) >= CRYPTO_MAX_ALG_NAME)
		return -ENAMETOOLONG;

	key = kmalloc(x->sskdf.key_len, GFP_KERNEL);
	if (!key)
		return -ENOMEM;

	hmac = crypto_alloc_shash(params->hash_name, 0, 0);
	if (IS_ERR(hmac)) {
		err = PTR_ERR(hmac);
		goto error_free_key;
	}

	err = crypto_shash_setkey(hmac, x->aead->alg_key,
				  (x->aead->alg_key_len + 7) / 8);
	if (err)
		goto error_free_hmac;

	session_id = cpu_to_be16(sx->id);
	info.iov_base = &session_id;
	info.iov_len = sizeof(session_id);
	err = crypto_hkdf_expand(hmac, &info, 1, key, x->sskdf.key_len);
	if (err)
		goto error_free_hmac;

	aead = crypto_alloc_aead(aead_name, 0, 0);
	err = PTR_ERR(aead);
	if (IS_ERR(aead))
		goto error_free_hmac;

	err = crypto_aead_setkey(aead, key, x->sskdf.key_len);
	if (err)
		goto error_free_aead;

	err = crypto_aead_setauthsize(aead, x->aead->alg_icv_len / 8);
	if (err)
		goto error_free_aead;

	sx->aead = aead;

	memzero_explicit(key, x->sskdf.key_len);
	kfree(key);
	crypto_free_shash(hmac);
	return 0;

error_free_aead:
	crypto_free_aead(aead);
error_free_hmac:
	crypto_free_shash(hmac);
error_free_key:
	memzero_explicit(key, x->sskdf.key_len);
	kfree(key);
	return err;
}
EXPORT_SYMBOL_GPL(eesp_sub_state_init);

void eesp_sub_state_destroy(struct xfrm_sub_state *sx)
{
	if (!sx->aead)
		return;

	crypto_free_aead(sx->aead);
	sx->aead = NULL;
}
EXPORT_SYMBOL_GPL(eesp_sub_state_destroy);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Generic EESP");
