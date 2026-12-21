// SPDX-License-Identifier: GPL-2.0-only
/*
 * xfrm_replay.c - xfrm replay detection, derived from xfrm_state.c.
 *
 * Copyright (C) 2010 secunet Security Networks AG
 * Copyright (C) 2010 Steffen Klassert <steffen.klassert@secunet.com>
 */

#include <linux/export.h>
#include <net/xfrm.h>

/*
 * The EESP sequence number is a full 64 bit counter that is transmitted
 * on every packet. So the receiver takes the high part from the wire and
 * must not derive it from the local state (as it is done for ESP with
 * ESN). The sequence number is taken from the skb cb, the same way the
 * input sequence number is passed for ESP with ESN.
 */
static u64 xfrm_replay_eesp_seq(const struct sk_buff *skb)
{
	return ((u64)be32_to_cpu(XFRM_SKB_CB(skb)->seq.input.hi) << 32) |
	       be32_to_cpu(XFRM_SKB_CB(skb)->seq.input.low);
}

u32 xfrm_replay_seqhi(struct xfrm_sub_state *sx, __be32 net_seq)
{
	u32 seq, seq_hi, bottom;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);

	if (!replay_esn)
		return 0;

	seq = ntohl(net_seq);
	seq_hi = replay_esn->seq_hi;
	bottom = replay_esn->seq - replay_esn->replay_window + 1;

	if (likely(replay_esn->seq >= replay_esn->replay_window - 1)) {
		/* A. same subspace */
		if (unlikely(seq < bottom))
			seq_hi++;
	} else {
		/* B. window spans two subspaces */
		if (unlikely(seq >= bottom))
			seq_hi--;
	}

	return seq_hi;
}
EXPORT_SYMBOL(xfrm_replay_seqhi);

static void xfrm_replay_notify_bmp(struct xfrm_state *x,
				   struct xfrm_sub_state *sx, int event);
static void xfrm_replay_notify_esn(struct xfrm_state *x,
				   struct xfrm_sub_state *sx, int event);

void xfrm_replay_notify(struct xfrm_state *x, struct xfrm_sub_state *sx,
			int event)
{
	struct km_event c = {};
	/* we send notify messages in case
	 *  1. we updated on of the sequence numbers, and the seqno difference
	 *     is at least x->replay_maxdiff, in this case we also update the
	 *     timeout of our timer function
	 *  2. if x->replay_maxage has elapsed since last update,
	 *     and there were changes
	 *
	 *  The state structure must be locked!
	 */

	if (!sx)
		return;

	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		xfrm_replay_notify_bmp(x, sx, event);
		return;
	case XFRM_REPLAY_MODE_ESN:
		xfrm_replay_notify_esn(x, sx, event);
		return;
	}

	switch (event) {
	case XFRM_REPLAY_UPDATE:
		if (!x->replay_maxdiff ||
		    ((sx->replay.seq - sx->preplay.seq < x->replay_maxdiff) &&
		    (sx->replay.oseq - sx->preplay.oseq < x->replay_maxdiff))) {
			if (READ_ONCE(x->xflags) & XFRM_TIME_DEFER)
				event = XFRM_REPLAY_TIMEOUT;
			else
				return;
		}

		break;

	case XFRM_REPLAY_TIMEOUT:
		if (memcmp(&sx->replay, &sx->preplay,
			   sizeof(struct xfrm_replay_state)) == 0) {
			write_seqlock(&x->slock);
			x->xflags |= XFRM_TIME_DEFER;
			write_sequnlock(&x->slock);
			return;
		}

		break;
	}

	memcpy(&sx->preplay, &sx->replay, sizeof(struct xfrm_replay_state));
	c.event = XFRM_MSG_NEWAE;
	c.data.aevent = event;
	c.sx = sx;
	km_state_notify(x, &c);

	if (x->replay_maxage &&
	    !mod_timer(&x->rtimer, jiffies + x->replay_maxage)) {
		write_seqlock(&x->slock);
		x->xflags &= ~XFRM_TIME_DEFER;
		write_sequnlock(&x->slock);
	}
}

static int __xfrm_replay_overflow(struct xfrm_state *x,
				  struct xfrm_sub_state *sx, struct sk_buff *skb)
{
	int err = 0;
	struct net *net = xs_net(x);

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		XFRM_SKB_CB(skb)->seq.output.low = ++sx->replay.oseq;
		XFRM_SKB_CB(skb)->seq.output.hi = 0;
		if (unlikely(sx->replay.oseq == 0) &&
		    !(x->props.extra_flags & XFRM_SA_XFLAG_OSEQ_MAY_WRAP)) {
			sx->replay.oseq--;
			xfrm_audit_state_replay_overflow(x, skb);
			err = -EOVERFLOW;

			return err;
		}
		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

static int xfrm_replay_check_legacy(struct xfrm_state *x, struct xfrm_sub_state *sx,
				    struct sk_buff *skb, __be32 net_seq)
{
	u32 diff;
	u32 seq = ntohl(net_seq);

	if (!x->props.replay_window)
		return 0;

	if (unlikely(seq == 0))
		goto err;

	if (likely(seq > sx->replay.seq))
		return 0;

	diff = sx->replay.seq - seq;
	if (diff >= x->props.replay_window) {
		sx->stats.replay_window++;
		goto err;
	}

	if (sx->replay.bitmap & (1U << diff)) {
		sx->stats.replay++;
		goto err;
	}
	return 0;

err:
	return -EINVAL;
}

static void xfrm_replay_advance_bmp(struct xfrm_sub_state *sx, __be32 net_seq);
static void xfrm_replay_advance_esn(struct xfrm_sub_state *sx, __be32 net_seq);
static void xfrm_replay_advance_eesp(struct xfrm_sub_state *sx, u64 seq);

void xfrm_replay_advance(struct xfrm_state *x, struct xfrm_sub_state *sx,
			 struct sk_buff *skb, __be32 net_seq)
{
	u32 diff, seq;

	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		xfrm_replay_advance_bmp(sx, net_seq);
		goto out;
	case XFRM_REPLAY_MODE_ESN:
		if (x->id.proto == IPPROTO_EESP) {
			xfrm_replay_advance_eesp(sx, xfrm_replay_eesp_seq(skb));
			goto out;
		}
		xfrm_replay_advance_esn(sx, net_seq);
		xfrm_dev_state_advance_esn(x);
		goto out;
	}

	if (!x->props.replay_window)
		return;

	seq = ntohl(net_seq);
	if (seq > sx->replay.seq) {
		diff = seq - sx->replay.seq;
		if (diff < x->props.replay_window)
			sx->replay.bitmap = ((sx->replay.bitmap) << diff) | 1;
		else
			sx->replay.bitmap = 1;
		sx->replay.seq = seq;
	} else {
		diff = sx->replay.seq - seq;
		sx->replay.bitmap |= (1U << diff);
	}

out:
	if (xfrm_aevent_is_on(xs_net(x)))
		xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
}

static int xfrm_replay_overflow_bmp(struct xfrm_state *x,
				    struct xfrm_sub_state *sx, struct sk_buff *skb)
{
	int err = 0;
	struct xfrm_replay_state_esn *replay_esn = sx->replay_esn;
	struct net *net = xs_net(x);

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		XFRM_SKB_CB(skb)->seq.output.low = ++replay_esn->oseq;
		XFRM_SKB_CB(skb)->seq.output.hi = 0;
		if (unlikely(replay_esn->oseq == 0) &&
		    !(x->props.extra_flags & XFRM_SA_XFLAG_OSEQ_MAY_WRAP)) {
			replay_esn->oseq--;
			xfrm_audit_state_replay_overflow(x, skb);
			err = -EOVERFLOW;

			return err;
		}
		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

static int xfrm_replay_check_bmp(struct xfrm_sub_state *sx,
				 struct sk_buff *skb, __be32 net_seq)
{
	unsigned int bitnr, nr;
	struct xfrm_replay_state_esn *replay_esn = sx->replay_esn;
	u32 pos;
	u32 seq = ntohl(net_seq);
	u32 diff =  replay_esn->seq - seq;

	if (!replay_esn->replay_window)
		return 0;

	if (unlikely(seq == 0))
		goto err;

	if (likely(seq > replay_esn->seq))
		return 0;

	if (diff >= replay_esn->replay_window) {
		sx->stats.replay_window++;
		goto err;
	}

	pos = (replay_esn->seq - 1) % replay_esn->replay_window;

	if (pos >= diff)
		bitnr = (pos - diff) % replay_esn->replay_window;
	else
		bitnr = replay_esn->replay_window - (diff - pos);

	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	if (replay_esn->bmp[nr] & (1U << bitnr))
		goto err_replay;

	return 0;

err_replay:
	sx->stats.replay++;
err:
	return -EINVAL;
}

static void xfrm_replay_advance_bmp(struct xfrm_sub_state *sx, __be32 net_seq)
{
	unsigned int bitnr, nr, i;
	u32 diff;
	struct xfrm_replay_state_esn *replay_esn = sx->replay_esn;
	u32 seq = ntohl(net_seq);
	u32 pos;

	if (!replay_esn->replay_window)
		return;

	pos = (replay_esn->seq - 1) % replay_esn->replay_window;

	if (seq > replay_esn->seq) {
		diff = seq - replay_esn->seq;

		if (diff < replay_esn->replay_window) {
			for (i = 1; i < diff; i++) {
				bitnr = (pos + i) % replay_esn->replay_window;
				nr = bitnr >> 5;
				bitnr = bitnr & 0x1F;
				replay_esn->bmp[nr] &=  ~(1U << bitnr);
			}
		} else {
			nr = (replay_esn->replay_window - 1) >> 5;
			for (i = 0; i <= nr; i++)
				replay_esn->bmp[i] = 0;
		}

		bitnr = (pos + diff) % replay_esn->replay_window;
		replay_esn->seq = seq;
	} else {
		diff = replay_esn->seq - seq;

		if (pos >= diff)
			bitnr = (pos - diff) % replay_esn->replay_window;
		else
			bitnr = replay_esn->replay_window - (diff - pos);
	}

	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	replay_esn->bmp[nr] |= (1U << bitnr);
}

static void xfrm_replay_notify_bmp(struct xfrm_state *x,
				   struct xfrm_sub_state *sx, int event)
{
	struct km_event c = {};
	struct xfrm_replay_state_esn *replay_esn;
	struct xfrm_replay_state_esn *preplay_esn;

	if (!sx)
		return;

	replay_esn = xfrm_replay_state_get(sx);
	preplay_esn = xfrm_preplay_state_get(sx);

	/* we send notify messages in case
	 *  1. we updated on of the sequence numbers, and the seqno difference
	 *     is at least x->replay_maxdiff, in this case we also update the
	 *     timeout of our timer function
	 *  2. if x->replay_maxage has elapsed since last update,
	 *     and there were changes
	 *
	 *  The state structure must be locked!
	 */

	switch (event) {
	case XFRM_REPLAY_UPDATE:
		if (!x->replay_maxdiff ||
		    ((replay_esn->seq - preplay_esn->seq < x->replay_maxdiff) &&
		    (replay_esn->oseq - preplay_esn->oseq
		     < x->replay_maxdiff))) {
			if (READ_ONCE(x->xflags) & XFRM_TIME_DEFER)
				event = XFRM_REPLAY_TIMEOUT;
			else
				return;
		}

		break;

	case XFRM_REPLAY_TIMEOUT:
		if (memcmp(replay_esn, preplay_esn,
			   xfrm_replay_state_esn_len(replay_esn)) == 0) {
			write_seqlock(&x->slock);
			x->xflags |= XFRM_TIME_DEFER;
			write_sequnlock(&x->slock);
			return;
		}

		break;
	}

	memcpy(preplay_esn, replay_esn,
	       xfrm_replay_state_esn_len(replay_esn));
	c.event = XFRM_MSG_NEWAE;
	c.data.aevent = event;
	c.sx = sx;
	km_state_notify(x, &c);

	if (x->replay_maxage &&
	    !mod_timer(&x->rtimer, jiffies + x->replay_maxage)) {
		write_seqlock(&x->slock);
		x->xflags &= ~XFRM_TIME_DEFER;
		write_sequnlock(&x->slock);
	}
}

static void xfrm_replay_notify_esn(struct xfrm_state *x,
				   struct xfrm_sub_state *sx, int event)
{
	u32 seq_diff, oseq_diff;
	struct km_event c = {};
	struct xfrm_replay_state_esn *replay_esn;
	struct xfrm_replay_state_esn *preplay_esn;

	if (!sx)
		return;

	replay_esn = xfrm_replay_state_get(sx);
	preplay_esn = xfrm_preplay_state_get(sx);

	/* we send notify messages in case
	 *  1. we updated on of the sequence numbers, and the seqno difference
	 *     is at least x->replay_maxdiff, in this case we also update the
	 *     timeout of our timer function
	 *  2. if x->replay_maxage has elapsed since last update,
	 *     and there were changes
	 *
	 *  The state structure must be locked!
	 */

	switch (event) {
	case XFRM_REPLAY_UPDATE:
		if (x->replay_maxdiff) {
			if (replay_esn->seq_hi == preplay_esn->seq_hi)
				seq_diff = replay_esn->seq - preplay_esn->seq;
			else
				seq_diff = ~preplay_esn->seq + replay_esn->seq
					   + 1;

			if (replay_esn->oseq_hi == preplay_esn->oseq_hi)
				oseq_diff = replay_esn->oseq
					    - preplay_esn->oseq;
			else
				oseq_diff = ~preplay_esn->oseq
					    + replay_esn->oseq + 1;

			if (seq_diff >= x->replay_maxdiff ||
			    oseq_diff >= x->replay_maxdiff)
				break;
		}

		if (READ_ONCE(x->xflags) & XFRM_TIME_DEFER)
			event = XFRM_REPLAY_TIMEOUT;
		else
			return;

		break;

	case XFRM_REPLAY_TIMEOUT:
		if (memcmp(replay_esn, preplay_esn,
			   xfrm_replay_state_esn_len(replay_esn)) == 0) {
			write_seqlock(&x->slock);
			x->xflags |= XFRM_TIME_DEFER;
			write_sequnlock(&x->slock);
			return;
		}

		break;
	}

	memcpy(preplay_esn, replay_esn,
	       xfrm_replay_state_esn_len(replay_esn));
	c.event = XFRM_MSG_NEWAE;
	c.data.aevent = event;
	c.sx = sx;
	km_state_notify(x, &c);

	if (x->replay_maxage &&
	    !mod_timer(&x->rtimer, jiffies + x->replay_maxage)) {
		write_seqlock(&x->slock);
		x->xflags &= ~XFRM_TIME_DEFER;
		write_sequnlock(&x->slock);
	}
}

static int xfrm_replay_overflow_esn(struct xfrm_state *x,
				    struct xfrm_sub_state *sx,
				     struct sk_buff *skb)
{
	int err = 0;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	struct net *net = xs_net(x);

	if (!replay_esn)
		return -EINVAL;

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		XFRM_SKB_CB(skb)->seq.output.low = ++replay_esn->oseq;
		XFRM_SKB_CB(skb)->seq.output.hi = replay_esn->oseq_hi;

		if (unlikely(replay_esn->oseq == 0)) {
			XFRM_SKB_CB(skb)->seq.output.hi = ++replay_esn->oseq_hi;

			if (replay_esn->oseq_hi == 0) {
				replay_esn->oseq--;
				replay_esn->oseq_hi--;
				xfrm_audit_state_replay_overflow(x, skb);
				err = -EOVERFLOW;

				return err;
			}
		}
		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

static int xfrm_replay_check_eesp(struct xfrm_sub_state *sx,
				  struct sk_buff *skb, u64 seq)
{
	unsigned int bitnr, nr;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	u64 top, diff;
	u32 wsize;

	if (!replay_esn)
		return -EINVAL;

	wsize = replay_esn->replay_window;
	if (!wsize)
		return 0;

	top = ((u64)replay_esn->seq_hi << 32) | replay_esn->seq;

	/* 0 is not a valid sequence number. */
	if (unlikely(seq == 0))
		goto err;

	/* the packet is newer than the window, it is always accepted */
	if (likely(seq > top))
		return 0;

	diff = top - seq;
	if (diff >= wsize) {
		sx->stats.replay_window++;
		goto err;
	}

	/* the packet is within the window, check the bitmap */
	bitnr = (u32)((seq - 1) % wsize);
	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	if (replay_esn->bmp[nr] & (1U << bitnr))
		goto err_replay;

	return 0;

err_replay:
	sx->stats.replay++;
err:
	return -EINVAL;
}

static int xfrm_replay_check_esn(struct xfrm_sub_state *sx,
				 struct sk_buff *skb, __be32 net_seq)
{
	unsigned int bitnr, nr;
	u32 diff;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	u32 pos;
	u32 seq = ntohl(net_seq);
	u32 wsize;
	u32 top;
	u32 bottom;

	if (!replay_esn)
		return -EINVAL;

	wsize = replay_esn->replay_window;
	top = replay_esn->seq;
	bottom = top - wsize + 1;

	if (!wsize)
		return 0;

	if (unlikely(seq == 0 && replay_esn->seq_hi == 0 &&
		     (replay_esn->seq < replay_esn->replay_window - 1)))
		goto err;

	diff = top - seq;

	if (likely(top >= wsize - 1)) {
		/* A. same subspace */
		if (likely(seq > top) || seq < bottom)
			return 0;
	} else {
		/* B. window spans two subspaces */
		if (likely(seq > top && seq < bottom))
			return 0;
		if (seq >= bottom)
			diff = ~seq + top + 1;
	}

	if (diff >= replay_esn->replay_window) {
		sx->stats.replay_window++;
		goto err;
	}

	pos = (replay_esn->seq - 1) % replay_esn->replay_window;

	if (pos >= diff)
		bitnr = (pos - diff) % replay_esn->replay_window;
	else
		bitnr = replay_esn->replay_window - (diff - pos);

	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	if (replay_esn->bmp[nr] & (1U << bitnr))
		goto err_replay;

	return 0;

err_replay:
	sx->stats.replay++;
err:
	return -EINVAL;
}

int xfrm_replay_check(struct xfrm_state *x, struct xfrm_sub_state *sx,
		      struct sk_buff *skb, __be32 net_seq)
{
	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		return xfrm_replay_check_bmp(sx, skb, net_seq);
	case XFRM_REPLAY_MODE_ESN:
		if (x->id.proto == IPPROTO_EESP)
			return xfrm_replay_check_eesp(sx, skb,
						      xfrm_replay_eesp_seq(skb));
		return xfrm_replay_check_esn(sx, skb, net_seq);
	}

	return xfrm_replay_check_legacy(x, sx, skb, net_seq);
}

static int xfrm_replay_recheck_esn(struct xfrm_sub_state *sx,
				   struct sk_buff *skb, __be32 net_seq)
{
	if (unlikely(XFRM_SKB_CB(skb)->seq.input.hi !=
		     htonl(xfrm_replay_seqhi(sx, net_seq)))) {
		sx->stats.replay_window++;
		return -EINVAL;
	}

	return xfrm_replay_check_esn(sx, skb, net_seq);
}

int xfrm_replay_recheck(struct xfrm_state *x, struct xfrm_sub_state *sx,
			struct sk_buff *skb, __be32 net_seq)
{
	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		/* no special recheck treatment */
		return xfrm_replay_check_bmp(sx, skb, net_seq);
	case XFRM_REPLAY_MODE_ESN:
		if (x->id.proto == IPPROTO_EESP)
			return xfrm_replay_check_eesp(sx, skb,
						      xfrm_replay_eesp_seq(skb));
		return xfrm_replay_recheck_esn(sx, skb, net_seq);
	}

	return xfrm_replay_check_legacy(x, sx, skb, net_seq);
}

static void xfrm_replay_advance_eesp(struct xfrm_sub_state *sx, u64 seq)
{
	unsigned int bitnr, nr, i;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	u64 top, diff;
	u32 wsize;

	if (!replay_esn)
		return;

	wsize = replay_esn->replay_window;
	if (!wsize)
		return;

	top = ((u64)replay_esn->seq_hi << 32) | replay_esn->seq;

	if (seq > top) {
		diff = seq - top;

		if (diff < wsize) {
			/*
			 * Clear the bits of the sequence numbers that were
			 * skipped. Their position in the window is reused by
			 * the new sequence number.
			 */
			for (i = 1; i < diff; i++) {
				bitnr = (u32)((seq - 1 - i) % wsize);
				nr = bitnr >> 5;
				bitnr = bitnr & 0x1F;
				replay_esn->bmp[nr] &= ~(1U << bitnr);
			}
		} else {
			/* the window is shifted completely, reset it */
			nr = (wsize - 1) >> 5;
			for (i = 0; i <= nr; i++)
				replay_esn->bmp[i] = 0;
		}

		replay_esn->seq_hi = seq >> 32;
		replay_esn->seq = (u32)seq;
	}

	/* mark the sequence number as received */
	bitnr = (u32)((seq - 1) % wsize);
	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	replay_esn->bmp[nr] |= (1U << bitnr);
}

static void xfrm_replay_advance_esn(struct xfrm_sub_state *sx, __be32 net_seq)
{
	unsigned int bitnr, nr, i;
	int wrap;
	u32 diff, pos, seq, seq_hi;
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);

	if (!replay_esn->replay_window)
		return;

	seq = ntohl(net_seq);
	pos = (replay_esn->seq - 1) % replay_esn->replay_window;
	seq_hi = xfrm_replay_seqhi(sx, net_seq);
	wrap = seq_hi - replay_esn->seq_hi;

	if ((!wrap && seq > replay_esn->seq) || wrap > 0) {
		if (likely(!wrap))
			diff = seq - replay_esn->seq;
		else
			diff = ~replay_esn->seq + seq + 1;

		if (diff < replay_esn->replay_window) {
			for (i = 1; i < diff; i++) {
				bitnr = (pos + i) % replay_esn->replay_window;
				nr = bitnr >> 5;
				bitnr = bitnr & 0x1F;
				replay_esn->bmp[nr] &=  ~(1U << bitnr);
			}
		} else {
			nr = (replay_esn->replay_window - 1) >> 5;
			for (i = 0; i <= nr; i++)
				replay_esn->bmp[i] = 0;
		}

		bitnr = (pos + diff) % replay_esn->replay_window;
		replay_esn->seq = seq;

		if (unlikely(wrap > 0))
			replay_esn->seq_hi++;
	} else {
		diff = replay_esn->seq - seq;

		if (pos >= diff)
			bitnr = (pos - diff) % replay_esn->replay_window;
		else
			bitnr = replay_esn->replay_window - (diff - pos);
	}

	nr = bitnr >> 5;
	bitnr = bitnr & 0x1F;
	replay_esn->bmp[nr] |= (1U << bitnr);
}

#ifdef CONFIG_XFRM_OFFLOAD
static int xfrm_replay_overflow_offload(struct xfrm_state *x,
					struct xfrm_sub_state *sx,
					struct sk_buff *skb)
{
	int err = 0;
	struct net *net = xs_net(x);
	struct xfrm_offload *xo = xfrm_offload(skb);
	__u32 oseq = sx->replay.oseq;

	if (!xo)
		return __xfrm_replay_overflow(x, sx, skb);

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		if (!skb_is_gso(skb)) {
			XFRM_SKB_CB(skb)->seq.output.low = ++oseq;
			xo->seq.low = oseq;
		} else {
			XFRM_SKB_CB(skb)->seq.output.low = oseq + 1;
			xo->seq.low = oseq + 1;
			oseq += skb_shinfo(skb)->gso_segs;
		}

		XFRM_SKB_CB(skb)->seq.output.hi = 0;
		xo->seq.hi = 0;
		if (unlikely(oseq < sx->replay.oseq) &&
		    !(x->props.extra_flags & XFRM_SA_XFLAG_OSEQ_MAY_WRAP)) {
			xfrm_audit_state_replay_overflow(x, skb);
			err = -EOVERFLOW;

			return err;
		}

		sx->replay.oseq = oseq;

		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

static int xfrm_replay_overflow_offload_bmp(struct xfrm_state *x,
					    struct xfrm_sub_state *sx,
					    struct sk_buff *skb)
{
	int err = 0;
	struct xfrm_offload *xo = xfrm_offload(skb);
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	struct net *net = xs_net(x);
	__u32 oseq = replay_esn->oseq;

	if (!xo)
		return xfrm_replay_overflow_bmp(x, sx, skb);

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		if (!skb_is_gso(skb)) {
			XFRM_SKB_CB(skb)->seq.output.low = ++oseq;
			xo->seq.low = oseq;
		} else {
			XFRM_SKB_CB(skb)->seq.output.low = oseq + 1;
			xo->seq.low = oseq + 1;
			oseq += skb_shinfo(skb)->gso_segs;
		}

		XFRM_SKB_CB(skb)->seq.output.hi = 0;
		xo->seq.hi = 0;
		if (unlikely(oseq < replay_esn->oseq) &&
		    !(x->props.extra_flags & XFRM_SA_XFLAG_OSEQ_MAY_WRAP)) {
			xfrm_audit_state_replay_overflow(x, skb);
			err = -EOVERFLOW;

			return err;
		} else {
			replay_esn->oseq = oseq;
		}

		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

static int xfrm_replay_overflow_offload_esn(struct xfrm_state *x,
					    struct xfrm_sub_state *sx,
					    struct sk_buff *skb)
{
	int err = 0;
	struct xfrm_offload *xo = xfrm_offload(skb);
	struct xfrm_replay_state_esn *replay_esn = xfrm_replay_state_get(sx);
	struct net *net = xs_net(x);
	__u32 oseq = replay_esn->oseq;
	__u32 oseq_hi = replay_esn->oseq_hi;

	if (!xo)
		return xfrm_replay_overflow_esn(x, sx, skb);

	if (x->type->flags & XFRM_TYPE_REPLAY_PROT) {
		if (!skb_is_gso(skb)) {
			XFRM_SKB_CB(skb)->seq.output.low = ++oseq;
			XFRM_SKB_CB(skb)->seq.output.hi = oseq_hi;
			xo->seq.low = oseq;
			xo->seq.hi = oseq_hi;
		} else {
			XFRM_SKB_CB(skb)->seq.output.low = oseq + 1;
			XFRM_SKB_CB(skb)->seq.output.hi = oseq_hi;
			xo->seq.low = oseq + 1;
			xo->seq.hi = oseq_hi;
			oseq += skb_shinfo(skb)->gso_segs;
		}

		if (unlikely(oseq < replay_esn->oseq)) {
			replay_esn->oseq_hi = ++oseq_hi;
			if (xo->seq.low < replay_esn->oseq) {
				XFRM_SKB_CB(skb)->seq.output.hi = oseq_hi;
				xo->seq.hi = oseq_hi;
			}
			if (replay_esn->oseq_hi == 0) {
				replay_esn->oseq--;
				replay_esn->oseq_hi--;
				xfrm_audit_state_replay_overflow(x, skb);
				err = -EOVERFLOW;

				return err;
			}
		}

		replay_esn->oseq = oseq;
		xfrm_dev_state_advance_esn(x);

		if (xfrm_aevent_is_on(net))
			xfrm_replay_notify(x, sx, XFRM_REPLAY_UPDATE);
	}

	return err;
}

int xfrm_replay_overflow(struct xfrm_state *x, struct xfrm_sub_state *sx,
			 struct sk_buff *skb)
{
	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		return xfrm_replay_overflow_offload_bmp(x, sx, skb);
	case XFRM_REPLAY_MODE_ESN:
		return xfrm_replay_overflow_offload_esn(x, sx, skb);
	}

	return xfrm_replay_overflow_offload(x, sx, skb);
}
#else
int xfrm_replay_overflow(struct xfrm_state *x, struct xfrm_sub_state *sx,
			 struct sk_buff *skb)
{
	switch (x->repl_mode) {
	case XFRM_REPLAY_MODE_LEGACY:
		break;
	case XFRM_REPLAY_MODE_BMP:
		return xfrm_replay_overflow_bmp(x, sx, skb);
	case XFRM_REPLAY_MODE_ESN:
		return xfrm_replay_overflow_esn(x, sx, skb);
	}

	return __xfrm_replay_overflow(x, sx, skb);
}
#endif

static int __xfrm_init_replay(struct xfrm_state *x, struct xfrm_sub_state *sx,
			      struct netlink_ext_ack *extack)
{
	struct xfrm_replay_state_esn *replay_esn;

	if (!sx)
		return -ENOENT;

	replay_esn = xfrm_replay_state_get(sx);

	/* replay_esn is initialized identically for each sub state, so we
	 * just take one from the local cpu for the sanity checks.
	 */
	if (replay_esn) {
		if (replay_esn->replay_window >
		    replay_esn->bmp_len * sizeof(__u32) * 8) {
			NL_SET_ERR_MSG(extack, "ESN replay window is too large for the chosen bitmap size");
			return -EINVAL;
		}

		if (x->props.flags & XFRM_STATE_ESN) {
			if (replay_esn->replay_window == 0 &&
			    (!x->dir || x->dir == XFRM_SA_DIR_IN)) {
				NL_SET_ERR_MSG(extack, "ESN replay window must be > 0");
				return -EINVAL;
			}
			x->repl_mode = XFRM_REPLAY_MODE_ESN;
		} else {
			x->repl_mode = XFRM_REPLAY_MODE_BMP;
		}
	} else {
		x->repl_mode = XFRM_REPLAY_MODE_LEGACY;
	}

	return 0;
}

int xfrm_init_replay(struct xfrm_state *x, struct netlink_ext_ack *extack)
{
	struct xfrm_sub_state *sx;
	int err;

	sx = xfrm_sub_state_lock_bh(x, x->id.proto, 0);
	if (!sx)
		return -ENOENT;
	err = __xfrm_init_replay(x, sx, extack);
	xfrm_sub_state_unlock_bh(x, sx);
	return err;
}
EXPORT_SYMBOL(xfrm_init_replay);
