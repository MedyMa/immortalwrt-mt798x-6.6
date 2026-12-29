#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "iwinfo.h"
#include "iwinfo_wext.h"
#include "mtwifi.h"
#include "mtk_phy.h"

#include "iwinfo_mtk_ccode.c"

static int mtk_get_freqlist(const char *dev, char *buf, int *len);
static int mtk_get_assoclist(const char *dev, char *buf, int *len);
static int mtk_get_assoc_bitrate(const char *dev, int *buf);

static inline int mtk_ioctl(const char *ifname, int cmd, struct iwreq *wrq)
{
	strncpy(wrq->ifr_name, ifname, IFNAMSIZ);
	return iwinfo_ioctl(cmd, wrq);
}

static int mtk_is_ifname(const char *devname)
{
	const char *suffix;

	if (!strncmp(devname, "apcli", 5))
		suffix = devname + 5;
	else if (!strncmp(devname, "ra", 2) &&
		 strncmp(devname, "radio", 5))
		suffix = devname + 2;
	else
		return 0;

	if (*suffix == 'i' || *suffix == 'x' || *suffix == 'e')
		suffix++;

	if (!isdigit((unsigned char)*suffix))
		return 0;

	while (isdigit((unsigned char)*suffix))
		suffix++;

	return *suffix == '\0';
}

static int mtk_dev2phy(const char *devname, char ifname[IFNAMSIZ])
{
	struct uci_section *s;
	const char *phy = NULL;
	int ret = -1;

	if (mtk_is_ifname(devname)) {
		if (strlen(devname) >= IFNAMSIZ)
			return -1;

		strncpy(ifname, devname, IFNAMSIZ - 1);
		ifname[IFNAMSIZ - 1] = '\0';
		return 0;
	}

	s = iwinfo_uci_get_radio(devname, "mtwifi");
	if (!s)
		goto out;

	phy = uci_lookup_option_string(uci_ctx, s, "phy");

	if (phy && *phy && strlen(phy) < IFNAMSIZ) {
		strncpy(ifname, phy, IFNAMSIZ - 1);
		ifname[IFNAMSIZ - 1] = '\0';
		ret = 0;
	}

out:
	iwinfo_uci_free();
	return ret;
}

static int mtk_probe(const char *dev)
{
	char ifname[IFNAMSIZ];

	return !mtk_dev2phy(dev, ifname);
}

static void mtk_close(void)
{
	iwinfo_close();
}

static int mtk_is_ifup(const char *ifname)
{
	struct ifreq ifr = {};

	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	ifr.ifr_name[IFNAMSIZ - 1] = '\0';

	if (iwinfo_ioctl(SIOCGIFFLAGS, &ifr) >= 0)
	{
		if (ifr.ifr_flags & IFF_UP)
			return 1;
	}

	return 0;
}

static int mtk_get_band_from_uci(const char *dev, int *buf)
{
	struct uci_section *s;
	const char *band = NULL;
	int ret = -1;

	s = iwinfo_uci_get_radio(dev, "mtwifi");
	if (!s)
		goto out;

	band = uci_lookup_option_string(uci_ctx, s, "band");
	if (!band)
		goto out;

	if (!strcmp(band, "2g"))
		*buf = MTK_CH_BAND_24G;
	else if (!strcmp(band, "5g"))
		*buf = MTK_CH_BAND_5G;
	else if (!strcmp(band, "6g"))
		*buf = MTK_CH_BAND_6G;
	else
		goto out;

	ret = 0;

out:
	iwinfo_uci_free();
	return ret;
}

static int mtk_get_radio_band(const char *dev, int *buf)
{
	char ifname[IFNAMSIZ];
	struct iwreq wrq = {};
	unsigned char band = 0xff;

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (!mtk_is_ifup(ifname))
		return -1;

	wrq.u.data.length = sizeof(band);
	wrq.u.data.pointer = &band;
	wrq.u.data.flags = OID_GET_WIRELESS_BAND;

	if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) >= 0 &&
	    wrq.u.data.length == sizeof(band) && band <= MTK_CH_BAND_6G) {
		*buf = band;
		return 0;
	}

	return -1;
}

static int mtk_get_band(const char *dev, int *buf)
{
	if (!mtk_get_band_from_uci(dev, buf))
		return 0;

	return mtk_get_radio_band(dev, buf);
}

static int mtk_get_phy_mode(const char *dev, unsigned long *buf)
{
	char ifname[IFNAMSIZ];
	struct iwreq wrq = {};

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (!mtk_is_ifup(ifname))
		return -1;

	wrq.u.data.length = sizeof(*buf);
	wrq.u.data.pointer = buf;
	wrq.u.data.flags = RT_OID_802_11_PHY_MODE;

	if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) >= 0)
		return 0;

	return -1;
}

static int mtk_band_from_frequency(int mhz)
{
	if (mhz >= 5925 && mhz <= 7125)
		return MTK_CH_BAND_6G;
	if (mhz >= 4910 && mhz < 5925)
		return MTK_CH_BAND_5G;
	if (mhz >= 2400 && mhz < 2500)
		return MTK_CH_BAND_24G;

	return -1;
}

static int mtk_channel_to_frequency(int channel, int band)
{
	if (channel <= 0)
		return -1;

	switch (band) {
	case MTK_CH_BAND_24G:
		return (channel == 14) ? 2484 : 2407 + channel * 5;

	case MTK_CH_BAND_5G:
		if (channel >= 182 && channel <= 196)
			return 4000 + channel * 5;
		return 5000 + channel * 5;

	case MTK_CH_BAND_6G:
		return (channel == 2) ? 5935 : 5950 + channel * 5;

	default:
		if (channel <= 13)
			return 2407 + channel * 5;
		if (channel == 14)
			return 2484;
		if (channel >= 182 && channel <= 196)
			return 4000 + channel * 5;
		return 5000 + channel * 5;
	}
}

static int mtk_iwinfo_band(int band)
{
	switch (band) {
	case MTK_CH_BAND_24G:
		return IWINFO_BAND_24;

	case MTK_CH_BAND_5G:
		return IWINFO_BAND_5;

	case MTK_CH_BAND_6G:
		return IWINFO_BAND_6;

	default:
		return 0;
	}
}

static int mtk_band_supports_n(int band, unsigned long wmode)
{
	switch (band) {
	case MTK_CH_BAND_24G:
		return !!(wmode & WMODE_GN);

	case MTK_CH_BAND_5G:
		return !!(wmode & WMODE_AN);

	default:
		return 0;
	}
}

static int mtk_band_supports_ax(int band, unsigned long wmode)
{
	switch (band) {
	case MTK_CH_BAND_24G:
		return !!(wmode & WMODE_AX_24G);

	case MTK_CH_BAND_5G:
		return !!(wmode & WMODE_AX_5G);

	case MTK_CH_BAND_6G:
		return !!(wmode & WMODE_AX_6G);

	default:
		return 0;
	}
}

static int mtk_band_supports_be(int band, unsigned long wmode)
{
	switch (band) {
	case MTK_CH_BAND_24G:
		return !!(wmode & WMODE_BE_24G);

	case MTK_CH_BAND_5G:
		return !!(wmode & WMODE_BE_5G);

	case MTK_CH_BAND_6G:
		return !!(wmode & WMODE_BE_6G);

	default:
		return 0;
	}
}

static void mtk_set_hwmodelist_for_band(int band, unsigned long wmode, int *buf)
{
	*buf = 0;

	switch (band) {
	case MTK_CH_BAND_24G:
		*buf = (IWINFO_80211_B | IWINFO_80211_G);
		break;

	case MTK_CH_BAND_6G:
		break;

	case MTK_CH_BAND_5G:
	default:
		*buf = IWINFO_80211_A;
		break;
	}

	if (!wmode) {
		switch (band) {
		case MTK_CH_BAND_24G:
			*buf |= (IWINFO_80211_N | IWINFO_80211_AX |
				 IWINFO_80211_BE);
			break;

		case MTK_CH_BAND_6G:
			*buf |= (IWINFO_80211_AX | IWINFO_80211_BE);
			break;

		case MTK_CH_BAND_5G:
		default:
			*buf |= (IWINFO_80211_N | IWINFO_80211_AC |
				 IWINFO_80211_AX | IWINFO_80211_BE);
			break;
		}

		return;
	}

	if (mtk_band_supports_n(band, wmode))
		*buf |= IWINFO_80211_N;

	if (band != MTK_CH_BAND_6G && WMODE_CAP_AC(wmode))
		*buf |= IWINFO_80211_AC;

	if (mtk_band_supports_ax(band, wmode))
		*buf |= IWINFO_80211_AX;

	if (mtk_band_supports_be(band, wmode))
		*buf |= IWINFO_80211_BE;

	if (!*buf) {
		switch (band) {
		case MTK_CH_BAND_24G:
			*buf = (IWINFO_80211_B | IWINFO_80211_G);
			break;

		case MTK_CH_BAND_5G:
			*buf = IWINFO_80211_A;
			break;

		default:
			break;
		}
	}

	if (band == MTK_CH_BAND_6G)
		*buf &= ~(IWINFO_80211_A | IWINFO_80211_B |
			  IWINFO_80211_G | IWINFO_80211_N |
			  IWINFO_80211_AC);
	else if (band == MTK_CH_BAND_24G)
		*buf &= ~IWINFO_80211_A;
}

static void mtk_set_htmodelist_for_band(int band, unsigned long wmode,
					int *buf)
{
	*buf = 0;

	if (!wmode) {
		switch (band) {
		case MTK_CH_BAND_24G:
			*buf = (IWINFO_HTMODE_HT20 | IWINFO_HTMODE_HT40 |
				IWINFO_HTMODE_HE20 | IWINFO_HTMODE_HE40 |
				IWINFO_HTMODE_EHT20 | IWINFO_HTMODE_EHT40);
			break;

		case MTK_CH_BAND_6G:
			*buf = (IWINFO_HTMODE_HE20 | IWINFO_HTMODE_HE40 |
				IWINFO_HTMODE_HE80 | IWINFO_HTMODE_HE80_80 |
				IWINFO_HTMODE_HE160 |
				IWINFO_HTMODE_EHT20 | IWINFO_HTMODE_EHT40 |
				IWINFO_HTMODE_EHT80 | IWINFO_HTMODE_EHT80_80 |
				IWINFO_HTMODE_EHT160 | IWINFO_HTMODE_EHT320);
			break;

		case MTK_CH_BAND_5G:
		default:
			*buf = (IWINFO_HTMODE_HT20 | IWINFO_HTMODE_HT40 |
				IWINFO_HTMODE_VHT20 | IWINFO_HTMODE_VHT40 |
				IWINFO_HTMODE_VHT80 | IWINFO_HTMODE_VHT80_80 |
				IWINFO_HTMODE_VHT160 |
				IWINFO_HTMODE_HE20 | IWINFO_HTMODE_HE40 |
				IWINFO_HTMODE_HE80 | IWINFO_HTMODE_HE80_80 |
				IWINFO_HTMODE_HE160 |
				IWINFO_HTMODE_EHT20 | IWINFO_HTMODE_EHT40 |
				IWINFO_HTMODE_EHT80 | IWINFO_HTMODE_EHT80_80 |
				IWINFO_HTMODE_EHT160);
			break;
		}

		return;
	}

	if (mtk_band_supports_n(band, wmode))
		*buf |= (IWINFO_HTMODE_HT20 | IWINFO_HTMODE_HT40);

	if (band != MTK_CH_BAND_6G && WMODE_CAP_AC(wmode)) {
		*buf |= (IWINFO_HTMODE_VHT20 | IWINFO_HTMODE_VHT40);

		if (band == MTK_CH_BAND_5G)
			*buf |= (IWINFO_HTMODE_VHT80 |
				 IWINFO_HTMODE_VHT80_80 |
				 IWINFO_HTMODE_VHT160);
	}

	if (mtk_band_supports_ax(band, wmode)) {
		*buf |= (IWINFO_HTMODE_HE20 | IWINFO_HTMODE_HE40);

		if (band != MTK_CH_BAND_24G)
			*buf |= (IWINFO_HTMODE_HE80 |
				 IWINFO_HTMODE_HE80_80 |
				 IWINFO_HTMODE_HE160);
	}

	if (mtk_band_supports_be(band, wmode)) {
		*buf |= (IWINFO_HTMODE_EHT20 | IWINFO_HTMODE_EHT40);

		if (band != MTK_CH_BAND_24G)
			*buf |= (IWINFO_HTMODE_EHT80 |
				 IWINFO_HTMODE_EHT80_80 |
				 IWINFO_HTMODE_EHT160);

		if (band == MTK_CH_BAND_6G)
			*buf |= IWINFO_HTMODE_EHT320;
	}

	if (!*buf) {
		switch (band) {
		case MTK_CH_BAND_24G:
		case MTK_CH_BAND_5G:
			*buf = (IWINFO_HTMODE_HT20 | IWINFO_HTMODE_HT40);
			break;

		default:
			break;
		}
	}
}

static int mtk_get_mode(const char *dev, int *buf)
{
	struct iwreq wrq;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if(mtk_ioctl(ifname, SIOCGIWMODE, &wrq) >= 0)
	{
		switch(wrq.u.mode)
		{
			case 1:
				*buf = IWINFO_OPMODE_ADHOC;
				break;

			case 2:
				*buf = IWINFO_OPMODE_CLIENT;
				break;

			case 3:
				*buf = IWINFO_OPMODE_MASTER;
				break;

			case 6:
				*buf = IWINFO_OPMODE_MONITOR;
				break;

			default:
				*buf = IWINFO_OPMODE_UNKNOWN;
				break;
		}

		return 0;
	}

	return -1;
}

static int mtk_get_ssid(const char *dev, char *buf)
{
	struct iwreq wrq = {};
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	wrq.u.essid.pointer = buf;
	wrq.u.essid.length  = IW_ESSID_MAX_SIZE;

	if(mtk_ioctl(ifname, SIOCGIWESSID, &wrq) >= 0)
		return 0;

	return -1;
}

static int mtk_get_bssid(const char *dev, char *buf)
{
	struct iwreq wrq;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if(mtk_ioctl(ifname, SIOCGIWAP, &wrq) >= 0)
	{
		sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
			(uint8_t)wrq.u.ap_addr.sa_data[0], (uint8_t)wrq.u.ap_addr.sa_data[1],
			(uint8_t)wrq.u.ap_addr.sa_data[2], (uint8_t)wrq.u.ap_addr.sa_data[3],
			(uint8_t)wrq.u.ap_addr.sa_data[4], (uint8_t)wrq.u.ap_addr.sa_data[5]);

		return 0;
	}

	return -1;
}

static int mtk_is_eht320(const char *dev)
{
	struct uci_section *s;
	const char *htmode, *punctured;
	int ret = 0;

	s = iwinfo_uci_get_radio(dev, "mtwifi");
	if (!s)
		goto out;

	htmode = uci_lookup_option_string(uci_ctx, s, "htmode");
	punctured = uci_lookup_option_string(uci_ctx, s, "eht240");
	if (htmode && (!strcmp(htmode, "EHT320") || !strcmp(htmode, "EHT320-1") ||
		       !strcmp(htmode, "EHT320-2")) && (!punctured || strcmp(punctured, "1")))
		ret = 1;

out:
	iwinfo_uci_free();
	return ret;
}

static int mtk_get_bitrate(const char *dev, int *buf)
{
	struct iwreq wrq;
	char ifname[IFNAMSIZ];
	uint64_t bitrate;
	int eht320;

	if (!mtk_get_assoc_bitrate(dev, buf))
		return 0;

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if(mtk_ioctl(ifname, SIOCGIWRATE, &wrq) >= 0)
	{
		bitrate = wrq.u.bitrate.value;
		eht320 = mtk_is_eht320(dev);

		if (eht320 &&
		    bitrate >= 500000000ULL && bitrate <= 530000000ULL)
			bitrate = 8647000000ULL;

		*buf = (bitrate / 1000);
		return 0;
	}

	return -1;
}

static int mtk_get_channel(const char *dev, int *buf)
{
	struct iwreq wrq;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (mtk_ioctl(ifname, SIOCGIWFREQ, &wrq) >= 0)
	{
		*buf = wrq.u.freq.m;
		return 0;
	}

	return -1;
}

static int mtk_get_center_chan1(const char *dev, int *buf)
{
	/* Not Supported */
	return -1;
}

static int mtk_get_center_chan2(const char *dev, int *buf)
{
	/* Not Supported */
	return -1;
}

static int mtk_get_frequency(const char *dev, int *buf)
{
	char chans[IWINFO_BUFSIZE] = { 0 };
	struct iwinfo_freqlist_entry *entry;
	int channel;
	int band;
	int len = 0;
	size_t offset;
	struct iwreq wrq;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (mtk_ioctl(ifname, SIOCGIWFREQ, &wrq) >= 0)
	{
		channel = wrq.u.freq.m;

		if (channel <= 0)
			return -1;

		if (!mtk_get_band(dev, &band)) {
			*buf = mtk_channel_to_frequency(channel, band);
			return (*buf > 0) ? 0 : -1;
		}

		if (!mtk_get_freqlist(dev, chans, &len)) {
			for (offset = 0;
			     offset + sizeof(*entry) <= (size_t)len;
			     offset += sizeof(*entry)) {
				entry = (struct iwinfo_freqlist_entry *)
					&chans[offset];

				if (entry->channel == channel) {
					*buf = entry->mhz;
					return 0;
				}
			}
		}

		*buf = mtk_channel_to_frequency(channel, -1);
		return (*buf > 0) ? 0 : -1;
	}

	return -1;
}

static int mtk_get_txpower(const char *dev, int *buf)
{
	struct iwreq wrq;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	wrq.u.txpower.flags = 0;

	if(mtk_ioctl(ifname, SIOCGIWTXPOW, &wrq) >= 0)
	{
		*buf = wrq.u.txpower.value;
		return 0;
	}

	return -1;
}

static int mtk_get_signal(const char *dev, int *buf)
{
	return mtk_get_txpower(dev, buf);
}

static int mtk_get_noise(const char *dev, int *buf)
{
	return -1;
}

static int mtk_get_quality(const char *dev, int *buf)
{
	*buf = 100;
	return 0;
}

static int mtk_get_quality_max(const char *dev, int *buf)
{
	*buf = 100;
	return 0;
}

/* Keep the result in kbit/s until presentation. Rounding to whole
 * Mbit/s before applying GI loses precision, especially at low MCS. */
static uint32_t mtk_eht_kbps(unsigned int nsd, unsigned int mcs,
                             unsigned int nss, unsigned int gi)
{
	/* Six times the coded data bits per subcarrier, MCS 0..13.
	 * Symbol duration includes GI, in tenths of a microsecond. */
	static const unsigned int bits6[] = { 3, 6, 9, 12, 18, 24, 27, 30, 36, 40, 45, 50, 54, 60 };
	static const unsigned int sym[] = { 136, 144, 160 };
	unsigned int denom;

	if (gi > 2 || !nss || nss > 4 || mcs == 14 || mcs > 15)
		return 0;

	/* EHT MCS 15 uses MCS 0 with dual carrier modulation. */
	denom = 6 * sym[gi];
	if (mcs == 15) {
		mcs = 0;
		denom *= 2;
	}
	return ((uint64_t)nsd * bits6[mcs] * nss * 10000 + denom / 2) / denom;
}

static void fill_rate_info(HTTRANSMIT_SETTING HTSetting,
	struct iwinfo_rate_entry *re, unsigned int mcs, unsigned int nss, int tx)
{
	enum { RATE_UNKNOWN, RATE_LEGACY, RATE_HE, RATE_EHT } family = RATE_UNKNOWN;
	unsigned long DataRate = 0;
	unsigned int table_mcs = mcs;
	uint8_t mode = HTSetting.field.MODE;
	uint8_t bw = HTSetting.field.BW;
	uint8_t short_gi = HTSetting.field.ShortGI;
	uint8_t table_bw = 0;
	int width_valid = 1;

	re->is_eht = 0;
	re->is_he = 0;
	re->is_vht = 0;
	re->is_ht = 0;
	re->is_short_gi = 0;
	re->is_40mhz = 0;
	re->is_80p80 = 0;
	re->is_eht_rx_mru_3x996 = 0;
	re->he_gi = 0;
	re->he_dcm = 0;
	re->eht_gi = 0;
	re->eht_dcm = 0;
	re->rate_issue = 0;
	re->mhz_hi = 0;
	re->mhz = 0;
	re->rate = 0;

	switch (mode) {
	case MODE_CCK:
	case MODE_OFDM:
	case MODE_HTMIX:
	case MODE_HTGREENFIELD:
	case MODE_VHT:
		family = RATE_LEGACY;
		break;
	case MODE_HE:
	case MODE_HE_24G:
	case MODE_HE_SU:
	case MODE_HE_EXT_SU:
	case MODE_HE_TRIG:
	case MODE_HE_MU:
		family = RATE_HE;
		break;
	case MODE_EHT:
	case MODE_EHT_ER_SU:
	case MODE_EHT_TB:
	case MODE_EHT_MU:
		family = RATE_EHT;
		break;
	default:
		family = RATE_UNKNOWN;
		break;
	}

	if (family == RATE_UNKNOWN) {
		re->mcs = 0;
		re->nss = 0;
		re->rate = 0;
		return;
	}

	if (family == RATE_LEGACY) {
		if (mode >= MODE_HTMIX && mode <= MODE_VHT && short_gi)
			re->is_short_gi = 1;
		if (mode == MODE_VHT)
			re->is_vht = 1;
		else if (mode >= MODE_HTMIX && mode <= MODE_HTGREENFIELD)
			re->is_ht = 1;

		/* The MTK rate word holds a per-direction OID width. A raw
		 * BW_160 can also represent 80+80; only BW_8080 proves the layout. */
		switch (bw) {
		case BW_5: re->mhz = 5; break;
		case BW_10: re->mhz = 10; break;
		case BW_20: re->mhz = 20; break;
		case BW_40: re->mhz = 40; break;
		case BW_80: re->mhz = 80; break;
		case BW_8080: re->is_80p80 = 1; /* fall through */
		case BW_160: re->mhz = 160; break;
		default: break;
		}

		if (mode == MODE_CCK) {
			static const uint16_t cck_kbps[] = { 1000, 2000, 5500, 11000, 0, 2000, 5500, 11000 };
			/* CCK cannot use LDPC or STBC. In particular 0x40
			 * cannot establish a 1 Mbit/s transmission. */
			if (bw != BW_20 || HTSetting.field.ldpc || HTSetting.field.STBC) {
				re->rate_issue = IWINFO_RATE_INVALID_CCK;
				re->mcs = 0;
				re->nss = 0;
				re->mhz = 0;
				re->is_80p80 = 0;
				return;
			}
			if (mcs < sizeof(cck_kbps) / sizeof(cck_kbps[0]))
				re->rate = cck_kbps[mcs];
			return;
		}
		if (mode == MODE_OFDM) {
			/* A duplicate PPDU has a reported width, not a wider OFDM rate. */
			static const uint16_t ofdm_20[] = { 6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000 };
			if (mcs < sizeof(ofdm_20) / sizeof(ofdm_20[0]) &&
			    (bw == BW_5 || bw == BW_10 || bw == BW_20))
				re->rate = (uint32_t)ofdm_20[mcs] * re->mhz / 20;
			return;
		}

		if ((re->is_ht && bw != BW_20 && bw != BW_40) ||
		    (re->is_vht && (bw == BW_5 || bw == BW_10))) {
			re->mhz = 0;
			re->is_80p80 = 0;
			return;
		}
		if (re->is_ht)
			re->nss = iwinfo_ht_nss(mcs, re->mhz);
		re->is_40mhz = re->mhz == 40;
		if (!re->mhz || short_gi > 1 || (re->is_vht && !re->nss))
			return;
		if (re->is_ht && mcs == 32) {
			if (bw == BW_40)
				re->rate = short_gi ? 6700 : 6000;
			return;
		}
		if ((re->is_ht && mcs > 31) || (re->is_vht && mcs > 11))
			return;
		if (bw == BW_8080)
			HTSetting.field.BW = BW_160; /* same VHT rate table */
		if (re->is_vht)
			HTSetting.field.MCS = ((re->nss - 1) << 4) | mcs;
		getRate(HTSetting, &DataRate);
		re->rate = (uint32_t)(DataRate * 1000);
		return;
	}

	if (family == RATE_HE) {
		re->is_he = 1;
		re->he_gi = short_gi;
		switch (bw) {
		case BW_20: re->mhz = 20; table_bw = 0; break;
		case BW_40: re->mhz = 40; table_bw = 1; break;
		case BW_80: re->mhz = 80; table_bw = 2; break;
		case BW_8080: re->is_80p80 = 1; /* fall through */
		case BW_160: re->mhz = 160; table_bw = 3; break;
		default: width_valid = 0; break;
		}
	} else {
		re->is_eht = 1;
		re->eht_gi = short_gi;
		/* EHT DUP (MCS 14) requires separate band validation below. */
		re->eht_dcm = (table_mcs == 15);
		switch (bw) {
		case BW_20: re->mhz = 20; table_bw = 0; break;
		case BW_40: re->mhz = 40; table_bw = 1; break;
		case BW_80: re->mhz = 80; table_bw = 2; break;
		case BW_8080: re->is_80p80 = 1; /* fall through */
		case BW_160: re->mhz = 160; table_bw = 3; break;
		case BW_320:
			re->mhz_hi = 320 / 256;
			re->mhz = 320 % 256;
			table_bw = 4;
			break;
		default: width_valid = 0; break;
		}
	}

	if (!width_valid) {
		re->mhz_hi = 0;
		re->mhz = 0;
	}
	re->is_40mhz = (re->mhz_hi * 256 + re->mhz == 40);

	if (!width_valid || nss < 1 || nss > 4 || short_gi > 2 ||
	    (family == RATE_HE && table_mcs >= 12) ||
	    (family == RATE_EHT && table_mcs >= 16)) {
		re->mcs = 0;
		re->nss = 0;
		re->he_dcm = 0;
		re->eht_dcm = 0;
		re->rate = 0;
		return;
	}

	/* Use the sampled tuple for nominal HE TX and EHT rates without
	 * a per-user RU. Keep HE RX dependent on its own allocation. */
	if (!tx && (mode == MODE_HE_TRIG || mode == MODE_HE_MU)) {
		re->rate_issue = mode == MODE_HE_TRIG ? IWINFO_RATE_TB_NO_RU : IWINFO_RATE_MU_NO_RU;
		return;
	}

	if (family == RATE_EHT) {
		static const unsigned int full_nsd[] = { 234, 468, 980, 1960, 3920 };

		re->rate = mtk_eht_kbps(full_nsd[table_bw], table_mcs, nss, short_gi);
		return;
	}

	get_rate_he(table_mcs, table_bw, nss, 0, &DataRate);

	if (short_gi == 1)
		DataRate = (DataRate * 967) >> 10;
	else if (short_gi == 2)
		DataRate = (DataRate * 870) >> 10;

	re->rate = (uint32_t)(DataRate * 1000);
}

/* MT7990 BE14 opt-in LastRxRate extension. Decode the allocation in
 * this vector only. Width constrains placement, never supplies the RU. */
static unsigned int be14_eht_nsd(unsigned int ru, unsigned int mhz)
{
	unsigned int idx = (ru >> 1) & 127;

	/* PS160 and B0 select the 160 and 80 MHz segments. A zero
	 * descriptor field is indistinguishable from missing telemetry. */
	if (!ru || (mhz < 320 && (ru & 256)) || (mhz < 160 && (ru & 1)))
		return 0;
	if (idx <= 36)
		return idx != 18 && idx < (mhz == 20 ? 9 : mhz == 40 ? 18 : 37) ? 24 : 0;
	if (idx <= 52)
		return idx < (mhz == 20 ? 41 : mhz == 40 ? 45 : 53) ? 48 : 0;
	if (idx <= 60)
		return idx < (mhz == 20 ? 55 : mhz == 40 ? 57 : 61) ? 102 : 0;
	if (idx <= 64)
		return mhz >= 20 * (idx - 60) ? 234 : 0;
	if (idx <= 66)
		return mhz >= 40 * (idx - 64) ? 468 : 0;
	if (idx == 67)
		return mhz >= 80 ? 980 : 0;
	if (idx == 68)
		return mhz >= 160 ? 1960 : 0;
	if (idx == 69)
		return mhz == 320 ? 3920 : 0;
	/* EHT MRUs. Restrict small combinations to complete 80 MHz
	 * segments. Larger combinations need at least 160 or 320 MHz. */
	if (idx <= 81)
		return mhz >= 80 ? 72 : 0;
	if (idx <= 89)
		return mhz >= 80 ? 126 : 0;
	if (idx <= 93)
		return mhz >= 80 ? 702 : 0;
	if (idx <= 95)
		return mhz >= 160 ? 1448 : 0;
	if (idx <= 99)
		return mhz >= 160 ? 1682 : 0;
	if (mhz != 320)
		return 0;
	if (idx <= 103)
		return 2428;
	if (idx == 104)
		return 2940;
	return idx <= 106 ? 3408 : 0;
}

static void be14_rx_rate(HTTRANSMIT_SETTING sample, struct iwinfo_rate_entry *re)
{
	unsigned int nsd, mcs = sample.field.MCS & 15;

	if ((sample.word >> 29) != 5 || !re->is_eht ||
	    (sample.field.MODE != MODE_EHT_MU && sample.field.MODE != MODE_EHT_TB) ||
	    !sample.field.ldpc || (sample.word & 0xe000) || re->is_80p80 ||
	    !re->nss || re->nss > 4 || mcs > 13 || re->eht_gi > 2)
		return;

	nsd = be14_eht_nsd((sample.word >> 20) & 511, re->mhz + 256 * re->mhz_hi);
	if (!nsd)
		return;
	re->rate = mtk_eht_kbps(nsd, mcs, re->nss, re->eht_gi);
	re->is_eht_rx_mru_3x996 = (nsd == 2940 && re->rate != 0);
	re->rate_issue = 0;
}

/* EHT DUP uses one stream, DCM and two copies of the same data.
 * A masked MCS nibble alone is insufficient. Verify the operating band
 * once per table, only for a possible DUP sample. Never infer it from UCI. */
static void mtk_eht_dup_rate(const char *dev, int *band, HTTRANSMIT_SETTING sample,
	struct iwinfo_rate_entry *re)
{
	unsigned int mhz = re->mhz + 256 * re->mhz_hi;

	if (!re->is_eht || re->nss != 1 || sample.field.MCS != 14 ||
	    (sample.field.MODE != MODE_EHT && sample.field.MODE != MODE_EHT_MU) ||
	    !sample.field.ldpc || sample.field.STBC || (sample.word >> 20) || re->is_80p80 ||
	    (mhz != 80 && mhz != 160 && mhz != 320))
		return;

	if (*band < 0 && mtk_get_radio_band(dev, band))
		*band = 0xff;
	if (*band != MTK_CH_BAND_6G)
		return;

	/* MCS 15 modulation over half the subcarriers, rounded only once. */
	re->rate = mtk_eht_kbps(490 * (mhz / 80), 15, 1, re->eht_gi);
	re->eht_dcm = 1;
}

static void mtk_parse_rateinfo(const char *dev, int *band, RT_802_11_MAC_ENTRY *pe,
	struct iwinfo_rate_entry *rx_rate, struct iwinfo_rate_entry *tx_rate)
{
	HTTRANSMIT_SETTING TxRate;
	HTTRANSMIT_SETTING RxRate;

	unsigned int mcs = 0, mcs_r = 0;
	unsigned int nss = 0, nss_r = 0;

	memset(rx_rate, 0, sizeof(struct iwinfo_rate_entry));
	memset(tx_rate, 0, sizeof(struct iwinfo_rate_entry));

	TxRate.word = pe->TxRate.word;
	RxRate.word = pe->LastRxRate.word;

	if (TxRate.field.MODE != MODE_UNKNOWN && (TxRate.word || pe->TxPackets)) {
		mcs = TxRate.field.MCS;

		if (TxRate.field.MODE >= MODE_VHT) {
			nss = ((mcs & (0x3 << 4)) >> 4) + 1;
			mcs = mcs & 0xF;
			tx_rate->nss = nss;
		} else {
			mcs = mcs & 0x3f;
			tx_rate->nss = 1;
		}

		tx_rate->mcs = mcs;
		fill_rate_info(TxRate, tx_rate, mcs, nss, 1);
		mtk_eht_dup_rate(dev, band, TxRate, tx_rate);
	}

	if (RxRate.field.MODE != MODE_UNKNOWN && (RxRate.word || pe->RxPackets)) {
		mcs_r = RxRate.field.MCS;

		if (RxRate.field.MODE >= MODE_VHT) {
			unsigned int nsts = ((mcs_r >> 4) & 3) + 1;
			unsigned int div = RxRate.field.STBC + 1;
			nss_r = nsts % div ? 0 : nsts / div;
			mcs_r = mcs_r & 0xF;
			rx_rate->nss = nss_r;
		} else {
			rx_rate->nss = 1;
		}

		rx_rate->mcs = mcs_r;
		fill_rate_info(RxRate, rx_rate, mcs_r, nss_r, 0);
		mtk_eht_dup_rate(dev, band, RxRate, rx_rate);
		be14_rx_rate(RxRate, rx_rate);
	}
}

#define BE14_TX_STATS_FLAG 0x4d3a

static RT_802_11_MAC_TABLE *mtk_get_mac_table(const char *dev, int *tx_stats)
{
	int rc;
	struct iwreq wrq = {};
	RT_802_11_MAC_TABLE *table;
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return NULL;

	table = calloc(1, sizeof(RT_802_11_MAC_TABLE));
	if (!table)
		return NULL;

	wrq.u.data.pointer = (caddr_t)table;
	wrq.u.data.length  = sizeof(RT_802_11_MAC_TABLE);
	/* Both newer snapshots preserve the first PPDU. Only request link
	 * counters for assoclist. Never retry a stale association (EAGAIN). */
	wrq.u.data.flags = !access("/sys/module/mt_wifi/parameters/be14_rate_retry_abi", F_OK)
		? 0x4d37 : 0x4d34;
	if (tx_stats && !access("/sys/module/mt_wifi/parameters/be14_tx_stats_abi", F_OK))
		wrq.u.data.flags = BE14_TX_STATS_FLAG;

	for (;;) {
		unsigned int requested = wrq.u.data.flags;

		rc = mtk_ioctl(ifname, RTPRIV_IOCTL_GET_MAC_TABLE_STRUCT, &wrq);
		if (rc >= 0 || !requested || (errno != EINVAL && errno != EOPNOTSUPP)) {
			if (tx_stats)
				*tx_stats = requested == BE14_TX_STATS_FLAG &&
					wrq.u.data.flags == BE14_TX_STATS_FLAG;
			break;
		}
		memset(table, 0, sizeof(*table));
		wrq.u.data.pointer = (caddr_t)table;
		wrq.u.data.length = sizeof(*table);
		wrq.u.data.flags = requested == BE14_TX_STATS_FLAG ? 0x4d37 : 0;
	}
	if (rc < 0 ||
	    wrq.u.data.length < offsetof(RT_802_11_MAC_TABLE, Entry) ||
	    wrq.u.data.length > sizeof(*table) ||
	    table->Num > (wrq.u.data.length - offsetof(RT_802_11_MAC_TABLE, Entry)) /
	                 sizeof(table->Entry[0])) {
		free(table);
		return NULL;
	}

	/* Never interpret legacy padding as allocation evidence. */
	if (wrq.u.data.flags != 0x4d34 && wrq.u.data.flags != 0x4d37 &&
	    wrq.u.data.flags != BE14_TX_STATS_FLAG) {
		size_t i;

		for (i = 0; i < table->Num; i++)
			table->Entry[i].LastRxRate.word &= 0xfffff;
	}
	return table;
}

static size_t mtk_mac_table_count(const RT_802_11_MAC_TABLE *table)
{
	if (table->Num > MAX_NUMBER_OF_MAC)
		return MAX_NUMBER_OF_MAC;

	return table->Num;
}

static void mtk_assoc_signal(const RT_802_11_MAC_ENTRY *pe,
                             struct iwinfo_assoclist_entry *e)
{
	int signal = pe->AvgRssi0;
	int noise = signal - pe->AvgSnr;

	/* Firmware maps invalid RCPI to -127. A missing SNR is zero.
	 * Validate in int before narrowing: -107 - 63 would wrap to +86.
	 * Zero is iwinfo's unknown value, never a measured noise floor. */
	if (signal >= 0 || signal <= -127)
		return;

	/* An idle affiliate can have no ACK sample. Do not use shared
	 * MLD packet counts to corroborate a contradictory ACK/SNR pair. */
	if (noise < INT8_MIN && !pe->TxBytes && pe->TxRate.field.MODE == MODE_UNKNOWN)
		return;

	e->signal = e->signal_avg = signal;
	if (pe->AvgSnr && noise >= INT8_MIN)
		e->noise = noise;
}

static int mtk_get_assoclist(const char *dev, char *buf, int *len)
{
	RT_802_11_MAC_TABLE *table;
	int band = -1;
	size_t count;
	size_t max_entries;
	size_t i;
	int tx_stats = 0;

	*len = 0;
	table = mtk_get_mac_table(dev, &tx_stats);
	if (!table)
		return -1;

	count = mtk_mac_table_count(table);
	max_entries = IWINFO_BUFSIZE / sizeof(struct iwinfo_assoclist_entry);
	if (count > max_entries)
		count = max_entries;

	for (i = 0; i < count; i++) {
		RT_802_11_MAC_ENTRY *pe = &(table->Entry[i]);
		struct iwinfo_assoclist_entry *e = (struct iwinfo_assoclist_entry *)buf + i;

		memset(e, 0, sizeof(*e));
		memcpy(e->mac, pe->Addr, 6);
		mtk_assoc_signal(pe, e);
		e->inactive = pe->InactiveTime;
		e->connected_time = pe->ConnectedTime;
		e->rx_packets = pe->RxPackets;
		e->tx_packets = pe->TxPackets;
		e->rx_bytes = pe->RxBytes;
		e->tx_bytes = pe->TxBytes;
		/* The driver may echo an unknown flag. Require the per-row
		 * version tag and independent sample bits, including real zeros. */
		if (tx_stats && (pe->TxStatsTag & ~3U) == 0x54580100U) {
			if (pe->TxStatsTag & 1) {
				e->tx_failed = pe->TxFailed;
				e->mtk_tx_failed_valid = 1;
			}
			if (pe->TxStatsTag & 2) {
				e->tx_retries = pe->TxRetries;
				e->mtk_tx_retries_valid = 1;
			}
		}
		mtk_parse_rateinfo(dev, &band, pe, &e->rx_rate, &e->tx_rate);
	}

	*len = count * sizeof(struct iwinfo_assoclist_entry);
	free(table);
	return 0;
}

static int mtk_get_assoc_bitrate(const char *dev, int *buf)
{
	RT_802_11_MAC_TABLE *table;
	struct iwinfo_rate_entry rx_rate;
	struct iwinfo_rate_entry tx_rate;
	uint32_t best = 0;
	int band = -1;
	size_t count;
	size_t i;

	table = mtk_get_mac_table(dev, NULL);
	if (!table)
		return -1;

	count = mtk_mac_table_count(table);
	for (i = 0; i < count; i++) {
		mtk_parse_rateinfo(dev, &band, &table->Entry[i], &rx_rate, &tx_rate);

		if (tx_rate.rate > best)
			best = tx_rate.rate;
		if (rx_rate.rate > best)
			best = rx_rate.rate;
	}

	free(table);

	if (!best)
		return -1;

	*buf = best;
	return 0;
}

static int mtk_get_txpwrlist(const char *dev, char *buf, int *len)
{
	return -1;
}

static int mtk_scan_channel(int band, int channel, uint32_t *mhz, uint8_t *iw_band)
{
	if (channel < 1)
		return -1;
	if (band < 0)
		band = channel <= 14 ? MTK_CH_BAND_24G : MTK_CH_BAND_5G;
	if ((band == MTK_CH_BAND_24G && channel > 14) ||
	    (band == MTK_CH_BAND_5G && channel > 196) ||
	    (band == MTK_CH_BAND_6G && channel > 233))
		return -1;

	*iw_band = mtk_iwinfo_band(band);
	*mhz = mtk_channel_to_frequency(channel, band);
	return *iw_band ? 0 : -1;
}

static int mtk_get_scanlist_dump(const char *ifname, int index, char *data,
				 size_t len, size_t *response_len)
{
	struct iwreq wrq = {};
	int index_len;
	int ret;

	index_len = snprintf(data, len, "%d", index);
	if (index_len < 0 || (size_t)index_len >= len)
		return -1;

	wrq.u.data.pointer = data;
	wrq.u.data.length = (uint16_t)index_len;
	wrq.u.data.flags = GET_MAC_TABLE_STRUCT_FLAG_RAW_SSID;

	ret = mtk_ioctl(ifname, RTPRIV_IOCTL_GSITESURVEY, &wrq);
	if (ret < 0)
		return ret;

	*response_len = wrq.u.data.length;
	return 0;
}

enum {
	SCAN_DATA_CH,
	SCAN_DATA_SSID,
	SCAN_DATA_BSSID,
	SCAN_DATA_SECURITY,
	SCAN_DATA_RSSI,
	SCAN_DATA_SIG,
	SCAN_DATA_WMODE,
	SCAN_DATA_EXTCH,
	SCAN_DATA_NT,
	SCAN_DATA_SSID_LEN,
	SCAN_DATA_MAX
};

#define MTK_SCANLIST_MAX_BSS 512
#define MTK_SCANLIST_RESPONSE_CAPACITY 5000
#define MTK_SCANLIST_SECURITY_MAX 64
/* BSS_ENTRY.Rssi is signed CHAR; the Vendor formatter adds 0x100. */
#define MTK_SCANLIST_MAX_ENCODED_RSSI 383

static int mtk_scanlist_field_fits(size_t row_len, size_t offset, size_t width)
{
	return offset <= row_len && width <= row_len - offset;
}

static int mtk_scanlist_parse_uint(const char *field, size_t field_len,
				   unsigned long max_value,
				   unsigned long *value)
{
	size_t i = 0;
	unsigned long parsed = 0;
	int digits = 0;

	while (i < field_len && field[i] == ' ')
		i++;

	while (i < field_len && field[i] >= '0' && field[i] <= '9') {
		unsigned long digit = (unsigned long)(field[i] - '0');

		if (digit > max_value || parsed > (max_value - digit) / 10)
			return -1;

		parsed = parsed * 10 + digit;
		digits++;
		i++;
	}

	if (!digits)
		return -1;

	while (i < field_len && field[i] == ' ')
		i++;

	if (i != field_len)
		return -1;

	*value = parsed;
	return 0;
}

static int mtk_scanlist_header_offsets(const char *header, size_t header_len,
				       size_t offsets[SCAN_DATA_MAX])
{
	static const size_t expected_offsets[SCAN_DATA_MAX] = {
		4, 8, 42, 62, 85, 93, 102, 114, 121, 124
	};
	static const char * const columns[SCAN_DATA_MAX] = {
		"Ch ", "SSID ", "BSSID ", "Security ", "Rssi", "Siganl",
		"W-Mode", "ExtCH", "NT", "SSID_Len"
	};
	int i;

	if (header_len < 4 || memcmp(header, "No  ", 4))
		return -1;

	for (i = 0; i < SCAN_DATA_MAX; i++) {
		offsets[i] = expected_offsets[i];
		if (offsets[i] + strlen(columns[i]) > header_len)
			return -1;
		if (memcmp(header + offsets[i], columns[i], strlen(columns[i])))
			return -1;
	}

	if (offsets[SCAN_DATA_CH] != 4 ||
	    offsets[SCAN_DATA_SSID] - offsets[SCAN_DATA_CH] != 4 ||
	    offsets[SCAN_DATA_BSSID] - offsets[SCAN_DATA_SSID] != 34 ||
	    offsets[SCAN_DATA_SECURITY] - offsets[SCAN_DATA_BSSID] != 20 ||
	    offsets[SCAN_DATA_RSSI] - offsets[SCAN_DATA_SECURITY] != 23 ||
	    offsets[SCAN_DATA_SIG] - offsets[SCAN_DATA_RSSI] != 8 ||
	    offsets[SCAN_DATA_WMODE] - offsets[SCAN_DATA_SIG] != 9 ||
	    offsets[SCAN_DATA_EXTCH] - offsets[SCAN_DATA_WMODE] != 12 ||
	    offsets[SCAN_DATA_NT] - offsets[SCAN_DATA_EXTCH] != 7 ||
	    offsets[SCAN_DATA_SSID_LEN] - offsets[SCAN_DATA_NT] != 3)
		return -1;

	return 0;
}

static int mtk_scanlist_fixed_field_matches(const char *field, size_t width,
					   const char *value)
{
	size_t value_len = strlen(value);
	size_t i;

	if (value_len > width || memcmp(field, value, value_len))
		return 0;

	for (i = value_len; i < width; i++) {
		if (field[i] != ' ')
			return 0;
	}

	return 1;
}

static int mtk_scanlist_row_offsets(const char *row, size_t row_len,
				    const size_t header_offsets[SCAN_DATA_MAX],
				    size_t row_offsets[SCAN_DATA_MAX])
{
	static const char * const wireless_modes[] = {
		"b", "a", "a/n", "a/n/ac", "b/g", "b/g/n", "b/g/n/ax",
		"a/n/ac/ax", "b/g/n/ax/be", "a/n/ac/ax/be", "unknown"
	};
	static const char * const ext_channels[] = {
		" ABOVE", " BELOW", " NONE"
	};
	size_t security_start = header_offsets[SCAN_DATA_SECURITY];
	size_t base_rssi = header_offsets[SCAN_DATA_RSSI];
	size_t candidate;
	size_t max_candidate;
	size_t found_rssi = 0;
	size_t found_wmode_width = 0;
	unsigned long value;
	unsigned long ssid_length;
	int found = 0;
	int i;

	if (row_len < 47 || base_rssi < security_start ||
	    base_rssi - security_start < 23)
		return -1;

	max_candidate = row_len - 47;
	if (max_candidate > security_start + MTK_SCANLIST_SECURITY_MAX)
		max_candidate = security_start + MTK_SCANLIST_SECURITY_MAX;
	if (max_candidate < base_rssi)
		return -1;

	for (candidate = base_rssi; candidate <= max_candidate; candidate++) {
		size_t wmode_start = candidate + 17;
		size_t security_width = candidate - security_start;
		size_t security_len = security_width;
		size_t j;
		int padding = 0;

		if (!mtk_scanlist_field_fits(row_len, candidate, 8) ||
		    !mtk_scanlist_field_fits(row_len, candidate + 8, 9))
			continue;

		if (mtk_scanlist_parse_uint(row + candidate, 8,
					    MTK_SCANLIST_MAX_ENCODED_RSSI, &value) ||
		    mtk_scanlist_parse_uint(row + candidate + 8, 9, 100, &value))
			continue;

		if (security_width > MTK_SCANLIST_SECURITY_MAX)
			continue;
		for (j = 0; j < security_width; j++) {
			if (row[security_start + j] == ' ') {
				padding = 1;
				security_len = j;
			} else if (padding || (unsigned char)row[security_start + j] < 0x21 ||
				   (unsigned char)row[security_start + j] > 0x7e) {
				break;
			}
		}
		if (j != security_width || security_len == 0)
			continue;

		for (i = 0; i < (int)(sizeof(wireless_modes) / sizeof(wireless_modes[0])); i++) {
			size_t wmode_width = strlen(wireless_modes[i]);
			size_t extch_start;
			size_t nt_start;
			size_t ssid_len_start;
			int matches_extch = 0;

			if (wmode_width < 11)
				wmode_width = 11;
			if (!mtk_scanlist_field_fits(row_len, wmode_start, wmode_width) ||
			    !mtk_scanlist_fixed_field_matches(row + wmode_start, wmode_width,
							     wireless_modes[i]))
				continue;

			extch_start = wmode_start + wmode_width;
			nt_start = extch_start + 7;
			ssid_len_start = nt_start + 4;
			if (!mtk_scanlist_field_fits(row_len, extch_start, 7) ||
			    !mtk_scanlist_field_fits(row_len, nt_start, 3) ||
			    !mtk_scanlist_field_fits(row_len, ssid_len_start - 1, 1) ||
			    row[ssid_len_start - 1] != ' ' ||
			    !mtk_scanlist_field_fits(row_len, ssid_len_start, 8) ||
			    mtk_scanlist_parse_uint(row + ssid_len_start, 8,
						    IWINFO_ESSID_MAX_SIZE, &ssid_length))
				continue;

			if (!((row[nt_start] == ' ' && row[nt_start + 1] == 'I' &&
			       row[nt_start + 2] == 'n') ||
			      (row[nt_start] == ' ' && row[nt_start + 1] == 'A' &&
			       row[nt_start + 2] == 'd')))
				continue;

			for (j = 0; j < (int)(sizeof(ext_channels) / sizeof(ext_channels[0])); j++) {
				if (mtk_scanlist_fixed_field_matches(row + extch_start, 7,
								     ext_channels[j])) {
					matches_extch = 1;
					break;
				}
			}
			if (!matches_extch)
				continue;

			if (found)
				return -1;
			found = 1;
			found_rssi = candidate;
			found_wmode_width = wmode_width;
		}
	}

	if (!found)
		return -1;

	memcpy(row_offsets, header_offsets, sizeof(size_t) * SCAN_DATA_MAX);
	row_offsets[SCAN_DATA_RSSI] = found_rssi;
	row_offsets[SCAN_DATA_SIG] = found_rssi + 8;
	row_offsets[SCAN_DATA_WMODE] = found_rssi + 17;
	row_offsets[SCAN_DATA_EXTCH] = found_rssi + 18 + found_wmode_width;
	row_offsets[SCAN_DATA_NT] = found_rssi + 25 + found_wmode_width;
	row_offsets[SCAN_DATA_SSID_LEN] = found_rssi + 28 + found_wmode_width;
	return 0;
}

static int mtk_scanlist_hex_nibble(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	if (value >= 'A' && value <= 'F')
		return value - 'A' + 10;
	return -1;
}

static int mtk_scanlist_parse_bssid(const char *field, size_t field_len,
				    uint8_t mac[6])
{
	size_t pos = 0;
	int i;

	if (field_len != 20)
		return -1;

	for (i = 0; i < 6; i++) {
		int high = mtk_scanlist_hex_nibble(field[pos]);
		int low = mtk_scanlist_hex_nibble(field[pos + 1]);

		if (high < 0 || low < 0)
			return -1;

		mac[i] = (uint8_t)((high << 4) | low);
		pos += 2;

		if (i < 5) {
			if (field[pos] != ':')
				return -1;
			pos++;
		}
	}

	if (pos != 17)
		return -1;

	while (pos < field_len) {
		if (field[pos] != ' ')
			return -1;
		pos++;
	}

	return 0;
}

static int mtk_scanlist_has_duplicate(const char *buf, size_t output_len,
				      const uint8_t mac[6], uint8_t channel)
{
	const struct iwinfo_scanlist_entry *cur;
	size_t off;

	for (off = 0; off + sizeof(*cur) <= output_len; off += sizeof(*cur)) {
		cur = (const struct iwinfo_scanlist_entry *)(buf + off);
		if (cur->channel == channel && memcmp(cur->mac, mac, 6) == 0)
			return 1;
	}

	return 0;
}

static void mtk_scanlist_parse_crypto(const char *security,
				      struct iwinfo_crypto_entry *crypto)
{
	if (!strcmp(security, "OPEN/NONE") || !strcmp(security, "UNKNOW/NONE"))
		return;

	if (strstr(security, "PSK") || strstr(security, "OWE") ||
	    strstr(security, "SAE") || strstr(security, "WPA") ||
	    strstr(security, "DPP") || strstr(security, "WEP") ||
	    strstr(security, "SHARED")) {
		crypto->enabled = true;
	} else {
		return;
	}

	if (strstr(security, "WPA1") || strstr(security, "WPAPSK") ||
	    !strncmp(security, "WPA/", 4))
		crypto->wpa_version |= 1 << 0;

	if (strstr(security, "WPA2"))
		crypto->wpa_version |= 1 << 1;

	if (strstr(security, "WPA3") || strstr(security, "SAE") ||
	    strstr(security, "OWE") || strstr(security, "DPP"))
		crypto->wpa_version |= 1 << 2;

	if (crypto->wpa_version) {
		if (strstr(security, "PSK"))
			crypto->auth_suites |= IWINFO_KMGMT_PSK;
		if (strstr(security, "SAE") || strstr(security, "WPA3PSK"))
			crypto->auth_suites |= IWINFO_KMGMT_SAE;
		if (strstr(security, "OWE"))
			crypto->auth_suites |= IWINFO_KMGMT_OWE;
		if (!(crypto->auth_suites &
		      (IWINFO_KMGMT_PSK | IWINFO_KMGMT_SAE | IWINFO_KMGMT_OWE)))
			crypto->auth_suites |= IWINFO_KMGMT_8021x;
	} else if (strstr(security, "WEP") || strstr(security, "SHARED")) {
		crypto->auth_algs |= IWINFO_AUTH_OPEN;
		if (strstr(security, "SHARED") || strstr(security, "WEPAUTO"))
			crypto->auth_algs |= IWINFO_AUTH_SHARED;
		crypto->pair_ciphers |= IWINFO_CIPHER_WEP40 | IWINFO_CIPHER_WEP104;
	}

	if (strstr(security, "AES"))
		crypto->pair_ciphers |= IWINFO_CIPHER_CCMP;

	if (strstr(security, "CCMP256"))
		crypto->pair_ciphers |= IWINFO_CIPHER_CCMP256;

	if (strstr(security, "TKIP"))
		crypto->pair_ciphers |= IWINFO_CIPHER_TKIP;

	if (strstr(security, "GCMP128"))
		crypto->pair_ciphers |= IWINFO_CIPHER_GCMP;

	if (strstr(security, "GCMP256"))
		crypto->pair_ciphers |= IWINFO_CIPHER_GCMP256;
}

static void mtk_scanlist_fill_ht_info(const char *row,
				      const size_t row_offsets[SCAN_DATA_MAX],
				      uint8_t channel,
				      struct iwinfo_scanlist_ht_chan_entry *ht)
{
	char wmode[24];
	size_t wmode_len;
	const char *extch = row + row_offsets[SCAN_DATA_EXTCH];

	if (!memcmp(extch, "ABOVE", 5)) {
		ht->primary_chan = channel;
		ht->secondary_chan_off = 1;
		ht->chan_width = 1;
		return;
	}

	if (!memcmp(extch, "BELOW", 5)) {
		ht->primary_chan = channel;
		ht->secondary_chan_off = 3;
		ht->chan_width = 1;
		return;
	}

	wmode_len = row_offsets[SCAN_DATA_EXTCH] - 1 - row_offsets[SCAN_DATA_WMODE];
	if (wmode_len >= sizeof(wmode))
		wmode_len = sizeof(wmode) - 1;
	memcpy(wmode, row + row_offsets[SCAN_DATA_WMODE], wmode_len);
	wmode[wmode_len] = '\0';

	if (strstr(wmode, "/n") || strstr(wmode, "ac") ||
	    strstr(wmode, "ax") || strstr(wmode, "be")) {
		ht->primary_chan = channel;
		ht->secondary_chan_off = 0;
		ht->chan_width = 0;
	}
}

static int mtk_scanlist_parse_page(char *data, size_t data_len,
				   int requested_index,
				   int radio_band,
				   char *buf, size_t output_cap,
				   size_t *output_len, int *total_out,
				   int *next_index)
{
	struct iwinfo_scanlist_entry *entry;
	char security[MTK_SCANLIST_SECURITY_MAX + 1];
	char *total_line;
	char *line_end;
	char *header;
	char *row;
	char *row_end;
	size_t offsets[SCAN_DATA_MAX];
	size_t row_offsets[SCAN_DATA_MAX];
	size_t total_line_len;
	size_t header_len;
	size_t row_len;
	size_t security_len;
	size_t ssid_len;
	size_t ssid_field_len;
	size_t last_row_index = (size_t)requested_index;
	unsigned long parsed;
	unsigned long row_index;
	unsigned long channel;
	unsigned long signal;
	unsigned long quality;
	unsigned long ssid_length;
	uint32_t entry_mhz;
	uint8_t entry_band;
	uint8_t mac[6];
	int total;
	int is_infrastructure;
	int saw_any_row = 0;

	if (data_len < 2 || data[0] != '\n' || data[data_len - 1] != '\n')
		return -1;

	total_line = data + 1;
	line_end = memchr(total_line, '\n', data_len - 1);
	if (!line_end)
		return -1;
	total_line_len = (size_t)(line_end - total_line);
	if (total_line_len < sizeof("Total=") - 1 ||
	    memcmp(total_line, "Total=", sizeof("Total=") - 1) ||
	    mtk_scanlist_parse_uint(total_line + sizeof("Total=") - 1,
				    total_line_len - (sizeof("Total=") - 1),
				    MTK_SCANLIST_MAX_BSS, &parsed))
		return -1;

	total = (int)parsed;
	if (total <= 0 || total > MTK_SCANLIST_MAX_BSS || requested_index < 0)
		return -1;

	if (requested_index >= total) {
		if (requested_index == 0)
			return -1;
		*total_out = total;
		*next_index = total;
		return 0;
	}

	header = line_end + 1;
	line_end = memchr(header, '\n', (size_t)((data + data_len) - header));
	if (!line_end)
		return -1;
	header_len = (size_t)(line_end - header);
	*line_end = '\0';
	if (mtk_scanlist_header_offsets(header, header_len, offsets))
		return -1;

	row = line_end + 1;
	while (row < data + data_len) {
		if (*output_len == output_cap)
			break;

		row_end = memchr(row, '\n', (size_t)((data + data_len) - row));
		if (!row_end)
			break;

		row_len = (size_t)(row_end - row);
		if (row_len == 0 ||
		    !mtk_scanlist_field_fits(row_len, 0, 4) ||
		    !mtk_scanlist_field_fits(row_len, offsets[SCAN_DATA_CH], 4) ||
		    !mtk_scanlist_field_fits(row_len, offsets[SCAN_DATA_SSID],
					     offsets[SCAN_DATA_BSSID] - offsets[SCAN_DATA_SSID]) ||
		    !mtk_scanlist_field_fits(row_len, offsets[SCAN_DATA_BSSID],
					     offsets[SCAN_DATA_SECURITY] - offsets[SCAN_DATA_BSSID]) ||
		    mtk_scanlist_row_offsets(row, row_len, offsets, row_offsets)) {
			row = row_end + 1;
			continue;
		}

		if (mtk_scanlist_parse_uint(row, 4, MTK_SCANLIST_MAX_BSS - 1,
					    &row_index) ||
		    row_index < (unsigned long)requested_index ||
		    row_index >= (unsigned long)total ||
		    (saw_any_row && row_index <= last_row_index) ||
		    mtk_scanlist_parse_uint(row + offsets[SCAN_DATA_CH], 4,
					    UINT8_MAX, &channel) ||
		    mtk_scanlist_parse_uint(row + row_offsets[SCAN_DATA_RSSI],
					    row_offsets[SCAN_DATA_SIG] - row_offsets[SCAN_DATA_RSSI],
					    MTK_SCANLIST_MAX_ENCODED_RSSI, &signal) ||
		    mtk_scanlist_parse_uint(row + row_offsets[SCAN_DATA_SIG],
					    row_offsets[SCAN_DATA_WMODE] - row_offsets[SCAN_DATA_SIG],
					    100, &quality) ||
		    mtk_scanlist_parse_uint(row + row_offsets[SCAN_DATA_SSID_LEN], 8,
					    IWINFO_ESSID_MAX_SIZE, &ssid_length)) {
			row = row_end + 1;
			continue;
		}

		if (mtk_scanlist_parse_bssid(row + offsets[SCAN_DATA_BSSID],
					     offsets[SCAN_DATA_SECURITY] - offsets[SCAN_DATA_BSSID],
					     mac)) {
			row = row_end + 1;
			continue;
		}

		ssid_field_len = offsets[SCAN_DATA_BSSID] - offsets[SCAN_DATA_SSID];
		ssid_len = (size_t)ssid_length;
		if (ssid_len > ssid_field_len ||
		    !mtk_scanlist_field_fits(row_len, offsets[SCAN_DATA_SSID], ssid_len)) {
			row = row_end + 1;
			continue;
		}

		security_len = row_offsets[SCAN_DATA_RSSI] - offsets[SCAN_DATA_SECURITY];
		while (security_len > 0 && row[offsets[SCAN_DATA_SECURITY] + security_len - 1] == ' ')
			security_len--;
		if (security_len == 0 || security_len >= sizeof(security)) {
			row = row_end + 1;
			continue;
		}
		memcpy(security, row + offsets[SCAN_DATA_SECURITY], security_len);
		security[security_len] = '\0';

		if (row[row_offsets[SCAN_DATA_NT]] == 'I' &&
		    row[row_offsets[SCAN_DATA_NT] + 1] == 'n' &&
		    row[row_offsets[SCAN_DATA_NT] + 2] == ' ') {
			is_infrastructure = 1;
		} else if (row[row_offsets[SCAN_DATA_NT]] == 'A' &&
			   row[row_offsets[SCAN_DATA_NT] + 1] == 'd' &&
			   row[row_offsets[SCAN_DATA_NT] + 2] == ' ') {
			is_infrastructure = 0;
		} else {
			row = row_end + 1;
			continue;
		}

		last_row_index = row_index;
		saw_any_row = 1;

		if (is_infrastructure &&
		    !mtk_scan_channel(radio_band, (int)channel,
					      &entry_mhz, &entry_band) &&
		    !mtk_scanlist_has_duplicate(buf, *output_len, mac,
						 (uint8_t)channel) &&
		    *output_len <= output_cap &&
		    output_cap - *output_len >= sizeof(*entry)) {
			if (signal > 255)
				signal = 255;
			else if (signal < 128)
				signal = 128;

			entry = (struct iwinfo_scanlist_entry *)(buf + *output_len);
			memset(entry, 0, sizeof(*entry));
			memcpy(entry->mac, mac, sizeof(mac));
			entry->band = entry_band;
			entry->channel = (uint8_t)channel;
			entry->mhz = entry_mhz;
			entry->signal = (uint8_t)signal;
			entry->quality = (uint8_t)quality;
			entry->quality_max = 100;
			entry->mode = IWINFO_OPMODE_MASTER;

			mtk_scanlist_fill_ht_info(row, row_offsets,
						  (uint8_t)channel,
						  &entry->ht_chan_info);
			mtk_scanlist_parse_crypto(security, &entry->crypto);

			memcpy(entry->ssid, row + offsets[SCAN_DATA_SSID], ssid_len);
			entry->ssid[ssid_len] = '\0';
			*output_len += sizeof(*entry);
		}

		row = row_end + 1;
	}

	*total_out = total;
	/* A nonempty table with no readable row made no progress. */
	*next_index = saw_any_row ? (int)(last_row_index + 1) : requested_index;
	return 0;
}

struct mtk_scan_target {
	int radio;
	int index;
	int band;
	int channel;
	int tracked;
	uint8_t bssid[6];
};

static int mtk_scan_binding(const char *dev, const char *ifname)
{
	struct uci_section *s, *other;
	struct uci_element *e;
	const char *phy, *owner, *value;
	int ret = -1;

	/* A direct BSS or APCLI name selects that live netdev explicitly. */
	if (mtk_is_ifname(dev))
		return strcmp(dev, ifname);
	s = iwinfo_uci_get_radio(dev, "mtwifi");
	if (!s)
		goto out;
	phy = uci_lookup_option_string(uci_ctx, s, "phy");
	owner = uci_lookup_option_string(uci_ctx, s, "devname");
	value = uci_lookup_option_string(uci_ctx, s, "disabled");
	if (value && (!strcmp(value, "1") || !strcmp(value, "true") ||
		      !strcmp(value, "on") || !strcmp(value, "yes")))
		goto out;
	if (!phy || strcmp(phy, ifname))
		goto out;
	uci_foreach_element(&s->package->sections, e) {
		other = uci_to_section(e);
		if (other == s || strcmp(other->type, "wifi-device"))
			continue;
		value = uci_lookup_option_string(uci_ctx, other, "type");
		if (!value || strcmp(value, "mtwifi"))
			continue;
		value = uci_lookup_option_string(uci_ctx, other, "disabled");
		if (value && (!strcmp(value, "1") || !strcmp(value, "true") ||
			      !strcmp(value, "on") || !strcmp(value, "yes")))
			continue;
		value = uci_lookup_option_string(uci_ctx, other, "phy");
		if (value && !strcmp(phy, value))
			goto out;
		value = uci_lookup_option_string(uci_ctx, other, "devname");
		if (owner && *owner && value && !strcmp(owner, value))
			goto out;
	}
	ret = 0;
out:
	iwinfo_uci_free();
	return ret;
}

/* SiteSurvey takes an interface, not a radio index. Check the binding
 * again after the wait so a reload cannot relabel another radio's dump. */
static int mtk_scan_target_get(const char *dev, const char *ifname,
			       struct mtk_scan_target *target)
{
	struct ifreq ifr = {};
	int configured = -1;

	if (mtk_scan_binding(dev, ifname) || !mtk_is_ifup(ifname))
		return -1;
	strcpy(ifr.ifr_name, ifname);
	if (iwinfo_ioctl(SIOCGIFINDEX, &ifr) < 0 || ifr.ifr_ifindex <= 0)
		return -1;
	memset(target, 0, sizeof(*target));
	target->index = ifr.ifr_ifindex;
	target->radio = -1;
	mtk_get_band_from_uci(dev, &configured);
	if (mtk_get_radio_band(ifname, &target->band)) {
		/* Older WEXT builds only expose the configured band. */
		target->band = configured;
	} else if (configured >= 0 && configured != target->band) {
		return -1;
	}
	if (mtk_get_channel(ifname, &target->channel))
		target->channel = 0;
	if (!strncmp(ifname, "ra", 2) &&
	    !access("/sys/module/mt_wifi/parameters/be14_outcome_abi", F_OK)) {
		struct iwreq wrq = {};
		unsigned char policy[144] = {};

		wrq.u.data.flags = 0x4d43;
		wrq.u.data.pointer = policy;
		wrq.u.data.length = sizeof(policy);
		if (mtk_ioctl(ifname, RTPRIV_IOCTL_GET_MAC_TABLE_STRUCT, &wrq) < 0 ||
		    wrq.u.data.flags != 0x4d43 || wrq.u.data.length != sizeof(policy) ||
		    memcmp(policy, "BWP3", 4) ||
		    policy[143] >= 3 || !policy[10] || target->channel != policy[10] ||
		    target->band < 0 || (target->band == MTK_CH_BAND_6G) != !!policy[12])
			return -1;
		target->radio = policy[143];
		memcpy(target->bssid, policy + 4, sizeof(target->bssid));
		target->tracked = !access("/sys/module/mt_wifi/parameters/be14_scan_abi", F_OK);
	}
	return 0;
}

static int mtk_scan_same(const struct mtk_scan_target *a, const struct mtk_scan_target *b)
{
	return a->radio == b->radio && a->index == b->index &&
	       a->band == b->band && a->channel == b->channel &&
	       a->tracked == b->tracked && !memcmp(a->bssid, b->bssid, sizeof(a->bssid));
}

struct mtk_scan_stamp {
	struct mtk_scan_target target;
	int64_t started_ms;
	uint32_t ticket;
};

/* BSC1 is an acknowledgement for one radio, interface and request.
 * A failed status read must never fall back to an unqualified dump. */
static int mtk_scan_status(const char *ifname, const struct mtk_scan_stamp *scan)
{
	struct iwreq wrq = {};
	uint8_t status[12] = {};
	uint32_t ticket;

	wrq.u.data.pointer = status;
	wrq.u.data.flags = 0x4d44;
	wrq.u.data.length = sizeof(status);
	if (mtk_ioctl(ifname, RTPRIV_IOCTL_GET_MAC_TABLE_STRUCT, &wrq) != 0 ||
	    wrq.u.data.flags != 0x4d44 || wrq.u.data.length != sizeof(status) ||
	    memcmp(status, "BSC1", 4) || status[4] != scan->target.radio || status[5] > 1)
		return -1;
	ticket = status[8] | ((uint32_t)status[9] << 8) |
		 ((uint32_t)status[10] << 16) | ((uint32_t)status[11] << 24);
	return ticket && ticket == scan->ticket ? status[5] : -1;
}

static int mtk_scan_wait(const char *ifname, const struct mtk_scan_stamp *scan)
{
	const struct timespec pause = { .tv_nsec = 200000000 };
	unsigned int i;
	int status;

	/* Keep the existing five second budget without blocking the driver. */
	for (i = 0; i <= 25; i++) {
		status = mtk_scan_status(ifname, scan);
		if (status != 0)
			return status == 1 ? 0 : -1;
		if (i == 25 || nanosleep(&pause, NULL))
			break;
	}
	return -1;
}

/* AP, secondary BSS and APCLI in the same WEXT namespace serialize
 * requests. Only the identical netdev may reuse its driver's last dump. */
static int mtk_scan_lock(const char *ifname)
{
	const char *suffix = ifname + (ifname[0] == 'r' ? 2 : 5);
	char path[64];
	struct stat st;
	int fd;

	snprintf(path, sizeof(path), "/var/run/iwinfo-mtk-scan-%c.lock",
		 isdigit((unsigned char)*suffix) ? '0' : *suffix);
	fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
	    st.st_uid != geteuid() || (st.st_mode & 0077) ||
	    flock(fd, LOCK_EX | LOCK_NB)) {
		close(fd);
		return -1;
	}
	return fd;
}

static int mtk_get_scanlist(const char *dev, char *buf, int *len)
{
	struct mtk_scan_stamp last, now = {};
	struct mtk_scan_target check;
	struct timespec ts;
	struct iwreq scan_wrq = {};
	char scan_cmd[1536] = "SiteSurvey=";
	char *data = NULL;
	size_t data_len = MTK_SCANLIST_RESPONSE_CAPACITY;
	size_t output_len = 0;
	size_t output_cap = IWINFO_BUFSIZE;
	size_t entry_cap = output_cap / sizeof(struct iwinfo_scanlist_entry);
	size_t response_len;
	size_t page_count = 0;
	int radio_band;
	char ifname[IFNAMSIZ];
	int requested_index = 0;
	int total = -1;
	int page_total;
	int next_index = -1;
	int ret = -1;
	int lock_fd, reuse = 0;

	*len = 0;
	if (mtk_dev2phy(dev, ifname) || !mtk_is_ifname(ifname))
		return -1;

	lock_fd = mtk_scan_lock(ifname);
	if (lock_fd < 0)
		return -1;
	if (mtk_scan_target_get(dev, ifname, &now.target) ||
	    clock_gettime(CLOCK_BOOTTIME, &ts))
		goto out;
	now.started_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	reuse = pread(lock_fd, &last, sizeof(last), 0) == sizeof(last) &&
		mtk_scan_same(&now.target, &last.target) &&
		now.target.band >= 0 && now.target.channel > 0 &&
		last.started_ms > 0 && last.started_ms <= now.started_ms &&
		now.started_ms - last.started_ms < 8000 &&
		(!now.target.tracked || mtk_scan_status(ifname, &last) == 1);
	if (reuse)
		now = last;
	output_cap = entry_cap * sizeof(struct iwinfo_scanlist_entry);

	data = (char *)malloc(data_len + 1);
	if (!data)
		goto out;

	radio_band = now.target.band;
	if (!reuse) {
		if (ftruncate(lock_fd, 0))
			goto out;
		scan_wrq.u.data.pointer = scan_cmd;
		if (now.target.tracked) {
			/* Requests are serialized by the per-radio lock. Zero is reserved. */
			now.ticket = (uint32_t)now.started_ms;
			if (!now.ticket)
				now.ticket = 1;
			snprintf(scan_cmd, sizeof(scan_cmd), "SiteSurveyRadio=%d-%d-%d-%d-%" PRIu32,
				 now.target.radio, now.target.index, now.target.channel,
				 radio_band, now.ticket);
		} else if (now.target.radio >= 0) {
			snprintf(scan_cmd, sizeof(scan_cmd), "SiteSurveyRadio=%d-%d-%d-%d",
				 now.target.radio, now.target.index, now.target.channel, radio_band);
		}
		scan_wrq.u.data.length = (uint16_t)strlen(scan_cmd);
		if (mtk_ioctl(ifname, RTPRIV_IOCTL_SET, &scan_wrq) != 0)
			goto out;
		if (now.target.tracked) {
			if (mtk_scan_wait(ifname, &now) ||
			    mtk_scan_target_get(dev, ifname, &check) ||
			    !mtk_scan_same(&now.target, &check))
				goto out;
		} else if (sleep(5)) {
			goto out;
		}
	}

	while (total < 0 || requested_index < total) {
		if (++page_count > MTK_SCANLIST_MAX_BSS)
			goto out;

		memset(data, 0, data_len + 1);
		if (mtk_get_scanlist_dump(ifname, requested_index, data, data_len,
					  &response_len) < 0) {
			if (!now.target.tracked && requested_index > 0 && output_len > 0) {
				*len = (int)output_len;
				ret = 0;
			}
			goto out;
		}

		if (response_len > data_len || response_len == 0)
			goto out;

		if (response_len == sizeof("No BssInfo\n") - 1 &&
		    !memcmp(data, "No BssInfo\n", sizeof("No BssInfo\n") - 1)) {
			if (now.target.tracked && (requested_index > 0 || reuse))
				goto out;
			if (requested_index > 0)
				*len = (int)output_len;
			ret = 0;
			goto out;
		}

		if (requested_index > 0 &&
		    response_len >= sizeof("BssInfo Idx(") - 1 &&
		    !memcmp(data, "BssInfo Idx(", sizeof("BssInfo Idx(") - 1)) {
			if (now.target.tracked)
				goto out;
			*len = (int)output_len;
			ret = 0;
			goto out;
		}

		data[response_len] = '\0';
		if (data[response_len - 1] != '\n')
			goto out;

		if (mtk_scanlist_parse_page(data, response_len, requested_index,
					    radio_band, buf, output_cap,
					    &output_len, &page_total,
					    &next_index))
			goto out;

		if (now.target.tracked && ((total >= 0 && total != page_total) ||
					   next_index <= requested_index))
			goto out;
		total = page_total;

		if (output_len == output_cap || next_index >= total) {
			*len = (int)output_len;
			ret = 0;
			goto out;
		}

		if (next_index <= requested_index) {
			if (output_len > 0) {
				*len = (int)output_len;
				ret = 0;
			}
			goto out;
		}

		requested_index = next_index;
	}

	*len = (int)output_len;
	ret = 0;
out:
	if (!ret && (mtk_scan_target_get(dev, ifname, &check) ||
		     !mtk_scan_same(&now.target, &check) ||
		     (now.target.tracked && mtk_scan_status(ifname, &now) != 1)))
		ret = -1;
	if (ret && reuse) {
		int cleared = ftruncate(lock_fd, 0);
		(void)cleared;
	}
	/* Only complete dumps are reusable. A short stamp is ignored on read. */
	if (!ret && !reuse && *len > 0 && total > 0 && next_index >= total) {
		ssize_t written = pwrite(lock_fd, &now, sizeof(now), 0);
		(void)written;
	}
	close(lock_fd);
	if (ret < 0)
		*len = 0;
	free(data);
	return ret;
}

static int mtk_wext_freq_to_mhz(const struct iw_freq *freq, uint32_t *mhz)
{
	int64_t value;
	int exponent;

	if (!freq || !mhz)
		return -1;

	/* Some WEXT implementations return MHz directly with exponent zero. */
	if (!freq->e && mtk_band_from_frequency(freq->m) >= 0) {
		*mhz = freq->m;
		return 0;
	}

	value = freq->m;
	exponent = freq->e;
	if (value <= 0 || exponent < 0 || exponent > 9)
		return -1;

	while (exponent < 6) {
		if (value % 10)
			return -1;
		value /= 10;
		exponent++;
	}

	while (exponent > 6) {
		if (value > UINT32_MAX / 10)
			return -1;
		value *= 10;
		exponent--;
	}

	if (value <= 0 || value > UINT32_MAX)
		return -1;

	*mhz = (uint32_t)value;
	return 0;
}

static uint8_t mtk_freq_band(uint32_t mhz)
{
	/* Match frequencies emitted by the selected Vendor channel_to_frequency(). */
	if ((mhz >= 2412 && mhz <= 2472 && (mhz - 2407) % 5 == 0) ||
	    mhz == 2484)
		return IWINFO_BAND_24;
	if ((mhz >= 4910 && mhz <= 4980 && (mhz - 4000) % 5 == 0) ||
	    (mhz >= 5005 && mhz <= 5905 && (mhz - 5000) % 5 == 0))
		return IWINFO_BAND_5;
	/* Channel 2 is the 5935 MHz exception; other 6 GHz values use 5950 + 5*channel. */
	if (mhz == 5935 ||
	    (mhz >= 5955 && mhz <= 7115 && (mhz - 5950) % 5 == 0))
		return IWINFO_BAND_6;

	return 0;
}

static int mtk_build_freqlist(const struct iw_range *range, size_t range_len,
			      char *buf, size_t buf_len, int *len)
{
	struct iwinfo_freqlist_entry entry;
	size_t count, capacity, required_len, i;

	if (!len)
		return -1;
	*len = 0;

	if (!range || !buf ||
	    range_len < offsetof(struct iw_range, num_frequency) +
			 sizeof(range->num_frequency) ||
	    range_len > sizeof(*range))
		return -1;

	count = range->num_frequency;
	capacity = buf_len / sizeof(entry);
	if (count > IW_MAX_FREQUENCIES || count > capacity)
		return -1;

	required_len = offsetof(struct iw_range, freq) +
		       count * sizeof(range->freq[0]);
	if (required_len > range_len)
		return -1;

	for (i = 0; i < count; i++) {
		memset(&entry, 0, sizeof(entry));
		if (mtk_wext_freq_to_mhz(&range->freq[i], &entry.mhz))
			return -1;

		entry.band = mtk_freq_band(entry.mhz);
		if (!entry.band)
			return -1;
		entry.channel = range->freq[i].i;
		entry.restricted = 0;

		memcpy(buf + i * sizeof(entry), &entry, sizeof(entry));
	}

	*len = (int)(count * sizeof(entry));
	return 0;
}

static int mtk_get_freqlist_by_ifname(const char *ifname, char *buf, int *len)
{
	struct iwreq wrq;
	struct iw_range range;

	if (!len)
		return -1;
	*len = 0;

	if (!ifname || !*ifname || !buf || !mtk_is_ifup(ifname))
		return -1;

	memset(&wrq, 0, sizeof(wrq));
	memset(&range, 0, sizeof(range));
	wrq.u.data.pointer = (caddr_t)&range;
	wrq.u.data.length = sizeof(range);
	wrq.u.data.flags = 0;

	if (mtk_ioctl(ifname, SIOCGIWRANGE, &wrq) < 0)
		return -1;

	return mtk_build_freqlist(&range, wrq.u.data.length, buf,
				  IWINFO_BUFSIZE, len);
}

static int mtk_get_freqlist(const char *dev, char *buf, int *len)
{
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	return mtk_get_freqlist_by_ifname(ifname, buf, len);
}

static int mtk_get_country(const char *dev, char *buf)
{
	char ifname[IFNAMSIZ];
	char data[4] = {0};
	struct iwreq wrq;

	if (mtk_dev2phy(dev, ifname))
		return -1;

	wrq.u.data.length = sizeof(data);
	wrq.u.data.pointer = &data;
	wrq.u.data.flags = OID_802_11_COUNTRYCODE;

	if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) >= 0)
	{
		memcpy(buf, data, 2);
		return 0;
	}
	return -1;
}

static int mtk_get_countrylist(const char *dev, char *buf, int *len)
{
	int count = sizeof(mtk_country_codes)/sizeof(mtk_country_codes[0]);
	struct iwinfo_country_entry *c = (struct iwinfo_country_entry *)buf;

	for (int i=0; i<count; i++) {
		c->iso3166 = mtk_country_codes[i][0]<<8 | mtk_country_codes[i][1];
		snprintf(c->ccode, sizeof(c->ccode), "%s", mtk_country_codes[i]);
		c++;
	}

	*len = (count * sizeof(struct iwinfo_country_entry));
	return 0;
}

static int mtk_get_hwmodelist(const char *dev, int *buf)
{
	char chans[IWINFO_BUFSIZE] = { 0 };
	struct iwinfo_freqlist_entry *e = NULL;
	int band;
	int len = 0;
	size_t offset;
	unsigned long wmode = 0;

	*buf = 0;
	mtk_get_phy_mode(dev, &wmode);

	if (!mtk_get_band(dev, &band)) {
		mtk_set_hwmodelist_for_band(band, wmode, buf);
		return 0;
	}

	if (!mtk_get_freqlist(dev, chans, &len))
	{
		for (offset = 0;
		     offset + sizeof(*e) <= (size_t)len;
		     offset += sizeof(*e)) {
			e = (struct iwinfo_freqlist_entry *)&chans[offset];
			band = mtk_band_from_frequency(e->mhz);
			if (band >= 0) {
				mtk_set_hwmodelist_for_band(band, wmode, buf);
				return 0;
			}
		}
	}

	return -1;
}

static int mtk_get_htmodelist(const char *dev, int *buf)
{
	char chans[IWINFO_BUFSIZE] = { 0 };
	struct iwinfo_freqlist_entry *e = NULL;
	int band;
	int len = 0;
	size_t offset;
	unsigned long wmode = 0;

	*buf = 0;
	mtk_get_phy_mode(dev, &wmode);

	if (!mtk_get_band(dev, &band)) {
		mtk_set_htmodelist_for_band(band, wmode, buf);
		return 0;
	}

	if (!mtk_get_freqlist(dev, chans, &len))
	{
		for (offset = 0;
		     offset + sizeof(*e) <= (size_t)len;
		     offset += sizeof(*e)) {
			e = (struct iwinfo_freqlist_entry *)&chans[offset];
			band = mtk_band_from_frequency(e->mhz);
			if (band >= 0) {
				mtk_set_htmodelist_for_band(band, wmode, buf);
				return 0;
			}
		}
	}

	return -1;
}

static int mtk_get_htmode(const char *dev, int *buf)
{
	char ifname[IFNAMSIZ];
	struct iwreq wrq = {};
	unsigned char bw = 0;
	unsigned long wmode = 0;

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (!mtk_is_ifup(ifname))
		return -1;

	wrq.u.data.length = sizeof(bw);
	wrq.u.data.pointer = &bw;
	wrq.u.data.flags = OID_802_11_BW;

	if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) == 0 && wrq.u.data.length == sizeof(bw))
	{
		wrq.u.data.length = sizeof(wmode);
		wrq.u.data.pointer = &wmode;
		wrq.u.data.flags = RT_OID_802_11_PHY_MODE;

		if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) == 0 && wrq.u.data.length == sizeof(wmode))
		{
			if (WMODE_CAP_BE(wmode)) {
				switch (bw) {
					case BW_20: *buf = IWINFO_HTMODE_EHT20; break;
					case BW_40: *buf = IWINFO_HTMODE_EHT40; break;
					case BW_80: *buf = IWINFO_HTMODE_EHT80; break;
					case BW_8080: *buf = IWINFO_HTMODE_EHT80_80; break;
					case BW_160: *buf = IWINFO_HTMODE_EHT160; break;
					case BW_320: *buf = IWINFO_HTMODE_EHT320; break;
					default: return -1;
				}
			} else if (WMODE_CAP_AX(wmode)) {
				switch (bw) {
					case BW_20: *buf = IWINFO_HTMODE_HE20; break;
					case BW_40: *buf = IWINFO_HTMODE_HE40; break;
					case BW_80: *buf = IWINFO_HTMODE_HE80; break;
					case BW_8080: *buf = IWINFO_HTMODE_HE80_80; break;
					case BW_160: *buf = IWINFO_HTMODE_HE160; break;
					default: return -1;
				}
			} else if (WMODE_CAP_AC(wmode)) {
				switch (bw) {
					case BW_20: *buf = IWINFO_HTMODE_VHT20; break;
					case BW_40: *buf = IWINFO_HTMODE_VHT40; break;
					case BW_80: *buf = IWINFO_HTMODE_VHT80; break;
					case BW_8080: *buf = IWINFO_HTMODE_VHT80_80; break;
					case BW_160: *buf = IWINFO_HTMODE_VHT160; break;
					default: return -1;
				}
			} else if (WMODE_CAP_N(wmode)) {
				switch (bw) {
					case BW_20: *buf = IWINFO_HTMODE_HT20; break;
					case BW_40: *buf = IWINFO_HTMODE_HT40; break;
					default: return -1;
				}
			} else if (wmode & (WMODE_A | WMODE_B | WMODE_G)) {
				*buf = IWINFO_HTMODE_NOHT;
			} else {
				return -1;
			}
			return 0;
		}
	}

	return -1;
}

static int mtk_get_encryption(const char *dev, char *buf)
{
	char ifname[IFNAMSIZ];
	struct iwreq wrq;
	struct security_info secinfo;
	unsigned int authMode, encryMode;
	struct iwinfo_crypto_entry *c = (struct iwinfo_crypto_entry *)buf;

	if (mtk_dev2phy(dev, ifname))
		return -1;

	if (!mtk_is_ifup(ifname))
		return -1;

	wrq.u.data.length = sizeof(secinfo);
	wrq.u.data.pointer = &secinfo;
	wrq.u.data.flags = OID_802_11_SECURITY_TYPE;

	if (mtk_ioctl(ifname, RT_PRIV_IOCTL, &wrq) >= 0)
	{
		authMode = secinfo.auth_mode;
		encryMode = secinfo.encryp_type;

		c->auth_algs |= IWINFO_AUTH_OPEN;
		if (IS_AKM_SHARED(authMode))
			c->auth_algs |= IWINFO_AUTH_SHARED;			

		if (IS_AKM_WPA1(authMode) || IS_AKM_FT_WPA2(authMode) || IS_AKM_WPANONE(authMode) ||
			IS_AKM_WPA3(authMode) || IS_AKM_WPA2(authMode) || IS_AKM_WPA3_192BIT(authMode))
			c->auth_suites |= IWINFO_KMGMT_8021x;

		if (IS_AKM_WPA1PSK(authMode) || IS_AKM_WPA2PSK(authMode) || IS_AKM_FT_WPA2PSK(authMode) ||
			IS_AKM_WPA2PSK_SHA256(authMode))
			c->auth_suites |= IWINFO_KMGMT_PSK;

		if (IS_AKM_FT_SAE_SHA256(authMode) || IS_AKM_SAE_SHA256(authMode))
			c->auth_suites |= IWINFO_KMGMT_SAE;

		if (IS_AKM_OWE(authMode))
			c->auth_suites |= IWINFO_KMGMT_OWE;

		if (IS_AKM_WPA1(authMode) || IS_AKM_WPA1PSK(authMode))
			c->wpa_version |= 1 << 0;

		if (IS_AKM_WPA2(authMode) || IS_AKM_WPA2PSK(authMode) || IS_AKM_FT_WPA2(authMode) ||
			IS_AKM_FT_WPA2PSK(authMode) || IS_AKM_WPA2_SHA256(authMode) || IS_AKM_WPA2PSK_SHA256(authMode) ||
			IS_AKM_FT_WPA2_SHA384(authMode))
			c->wpa_version |= 1 << 1;

		if (IS_AKM_WPA3(authMode) || IS_AKM_WPA3PSK(authMode) ||
			IS_AKM_WPA3_192BIT(authMode) || IS_AKM_OWE(authMode))
			c->wpa_version |= 1 << 2;

		if (IS_CIPHER_NONE(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_NONE;

		if (IS_CIPHER_WEP40(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_WEP40;

		if (IS_CIPHER_WEP104(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_WEP104;

		if (IS_CIPHER_TKIP(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_TKIP;

		if (IS_CIPHER_CCMP128(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_CCMP;

		if (IS_CIPHER_GCMP128(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_GCMP;

		if (IS_CIPHER_CCMP256(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_CCMP256;

		if (IS_CIPHER_GCMP256(encryMode))
			c->pair_ciphers |= IWINFO_CIPHER_GCMP256;

		c->group_ciphers = c->pair_ciphers;

		if (IS_AKM_OPEN(authMode) && IS_CIPHER_NONE(encryMode))
			c->enabled = 0;
		else
			c->enabled = 1;

		return 0;
	}

	return -1;
}

/* This callback takes a wifi-device section, not an arbitrary netdev. */
static int mtk_lookup_phy(const char *section, char *buf)
{
	struct uci_section *s;
	const char *path, *mac;
	int ret = -1;

	if (!section || !*section || !buf)
		return -1;
	s = iwinfo_uci_get_radio(section, "mtwifi");
	if (s) {
		path = uci_lookup_option_string(uci_ctx, s, "path");
		mac = uci_lookup_option_string(uci_ctx, s, "macaddr");
		if ((!path || !*path) && (!mac || !*mac))
			ret = mtk_configured_wiphy(uci_lookup_option_string(uci_ctx, s, "phy"), buf);
	}
	iwinfo_uci_free();
	return ret;
}

static int mtk_get_phyname(const char *dev, char *buf)
{
	char ifname[IFNAMSIZ];

	if (mtk_dev2phy(dev, ifname))
		return -1;

	strcpy(buf, ifname);

	return 0;
}

static int mtk_get_mbssid_support(const char *dev, int *buf)
{
	*buf = 1;
	return 0;
}

static int mtk_get_l1profile_attr(const char *attr, char *data, int len)
{
	FILE *fp;
	char *key, *val, buf[512];

	fp = fopen(MTK_L1_PROFILE_PATH, "r");
	if (!fp)
		return -1;

	while (fgets(buf, sizeof(buf), fp))
	{
		key = strtok(buf, " =\n");
		val = strtok(NULL, "\n");
		
		if (!key || !val || !*key || *key == '#')
			continue;

		if (!strcmp(key, attr))
		{
			//printf("l1profile key=%s, val=%s\n", key, val);
			snprintf(data, len, "%s", val);
			fclose(fp);
			return 0;
		}
	}

	fclose(fp);
	return -1;
}

static int mtk_get_hardware_id_from_l1profile(struct iwinfo_hardware_id *id)
{
	const char *attr = "INDEX0";
	char buf[16] = {0};

	if (mtk_get_l1profile_attr(attr, buf, sizeof(buf)) < 0)
		return -1;
	
	if (!strcmp(buf, "MT7981")) {
		id->vendor_id = 0x14c3;
		id->device_id = 0x7981;
		id->subsystem_vendor_id = id->vendor_id;
		id->subsystem_device_id = id->device_id;
	} else if (!strcmp(buf, "MT7992")) {
		id->vendor_id = 0x14c3;
		id->device_id = 0x7992;
		id->subsystem_vendor_id = id->vendor_id;
		id->subsystem_device_id = id->device_id;
	} else if (!strcmp(buf, "MT7990")) {
		id->vendor_id = 0x14c3;
		id->device_id = 0x7990;
		id->subsystem_vendor_id = id->vendor_id;
		id->subsystem_device_id = id->device_id;
	} else {
		return -1;
	}

	return 0;
}

static int mtk_get_hardware_id(const char *dev, char *buf)
{
	struct iwinfo_hardware_id *id = (struct iwinfo_hardware_id *)buf;
	int ret = 0;

	memset(id, 0, sizeof(*id));

	ret = iwinfo_hardware_id_from_mtd(id);
	if (ret != 0)
		ret = mtk_get_hardware_id_from_l1profile(id);

	return ret;
}

static const struct iwinfo_hardware_entry *
mtk_get_hardware_entry(const char *dev)
{
	struct iwinfo_hardware_id id;

	if (mtk_get_hardware_id(dev, (char *)&id))
		return NULL;

	return iwinfo_hardware(&id);
}

static int mtk_get_hardware_name(const char *dev, char *buf)
{
	const struct iwinfo_hardware_entry *hw;

	if (!(hw = mtk_get_hardware_entry(dev)))
		sprintf(buf, "%s", "MediaTek");
	else
		sprintf(buf, "%s %s", hw->vendor_name, hw->device_name);

	return 0;
}

static int mtk_get_txpower_offset(const char *dev, int *buf)
{
	/* Stub */
	*buf = 0;
	return -1;
}

static int mtk_get_frequency_offset(const char *dev, int *buf)
{
	/* Stub */
	*buf = 0;
	return -1;
}

const struct iwinfo_ops mtk_ops = {
	.name             = "mtk",
	.probe            = mtk_probe,
	.channel          = mtk_get_channel,
	.center_chan1     = mtk_get_center_chan1,
	.center_chan2     = mtk_get_center_chan2,
	.frequency        = mtk_get_frequency,
	.frequency_offset = mtk_get_frequency_offset,
	.txpower          = mtk_get_txpower,
	.txpower_offset   = mtk_get_txpower_offset,
	.bitrate          = mtk_get_bitrate,
	.signal           = mtk_get_signal,
	.noise            = mtk_get_noise,
	.quality          = mtk_get_quality,
	.quality_max      = mtk_get_quality_max,
	.mbssid_support   = mtk_get_mbssid_support,
	.hwmodelist       = mtk_get_hwmodelist,
	.htmodelist       = mtk_get_htmodelist,
	.htmode           = mtk_get_htmode,
	.mode             = mtk_get_mode,
	.ssid             = mtk_get_ssid,
	.bssid            = mtk_get_bssid,
	.country          = mtk_get_country,
	.countrylist      = mtk_get_countrylist,
	.hardware_id      = mtk_get_hardware_id,
	.hardware_name    = mtk_get_hardware_name,
	.encryption       = mtk_get_encryption,
	.phyname          = mtk_get_phyname,
	.lookup_phy       = mtk_lookup_phy,
	.assoclist        = mtk_get_assoclist,
	.txpwrlist        = mtk_get_txpwrlist,
	.scanlist         = mtk_get_scanlist,
	.freqlist         = mtk_get_freqlist,
	.close            = mtk_close,
};
