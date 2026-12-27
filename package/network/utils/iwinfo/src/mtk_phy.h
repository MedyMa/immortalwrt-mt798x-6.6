/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef IWINFO_MTK_PHY_H
#define IWINFO_MTK_PHY_H

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "api/nl80211.h"
#include "iwinfo/utils.h"

static int mtk_configured_wiphy(const char *phy, char *buf)
{
	char path[sizeof("/sys/class/net//phy80211/name") + NL80211_WIPHY_NAME_MAXLEN];
	char name[NL80211_WIPHY_NAME_MAXLEN + 2], link[sizeof(name)];
	FILE *fp;
	int legacy;

	if (!phy || !*phy || strlen(phy) > NL80211_WIPHY_NAME_MAXLEN ||
	    strpbrk(phy, "/\r\n") || !strcmp(phy, ".") || !strcmp(phy, ".."))
		return -1;

	/* These main_ifname values, not band numbers, are written by mtwifi-cfg. */
	legacy = !strcmp(phy, "ra0") || !strcmp(phy, "rai0") || !strcmp(phy, "rax0");
	if (legacy) {
		snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211/name", phy);
		fp = fopen(path, "r");
		if (!fp)
			return -1;
		int valid = fgets(link, sizeof(link), fp) && strchr(link, '\n');
		fclose(fp);
		if (!valid)
			return -1;
		link[strcspn(link, "\n")] = '\0';
		if (!*link || strpbrk(link, "/\r") || !strcmp(link, ".") || !strcmp(link, ".."))
			return -1;
	}

	snprintf(path, sizeof(path), "/sys/class/ieee80211/%s/name", phy);
	fp = fopen(path, "r");
	if (!fp) {
		if (!legacy || errno != ENOENT)
			return -1;
		strcpy(buf, link);
		return 0;
	}
	int valid = fgets(name, sizeof(name), fp) && strchr(name, '\n');
	fclose(fp);
	if (!valid)
		return -1;
	name[strcspn(name, "\n")] = '\0';
	if (strcmp(name, phy) || (legacy && strcmp(name, link)))
		return -1;
	strcpy(buf, name);
	return 0;
}
#endif
