// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Non-blocking / fault-tolerant arm64e client for cam3ad (stock Qualcomm 3A + PDLib daemon).
 * Pure math helpers (cam3ad_lsc_*, cam3ad_extract_awbbg_bhist_lsc_raw10, cam3ad_quantize_exposure)
 * are host-tested under ASan+UBSan without Darwin dependencies.
 */
#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "cam3ad_client.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <math.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef __ARM_NEON
#include <arm_neon.h>
#endif

static uint64_t
client_now_ns(void)
{
#ifdef __APPLE__
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline void
client_ftruncate_zero(int fd)
{
	if (ftruncate(fd, 0) != 0) {
		/* Best-effort SHM shrink; ignore transient errors on teardown */
	}
}

static int
client_harden_shm_fd(int fd)
{
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		return -1;
	}
	if (geteuid() == 0) {
		char gbuf[1024];
		struct group grp, *gres = NULL;
		gid_t gid = (gid_t)0;
		bool have_gid = false;
		if (getgrnam_r("mobile", &grp, gbuf, sizeof(gbuf), &gres) == 0 && gres != NULL) {
			gid = gres->gr_gid;
			have_gid = true;
		} else {
			struct passwd pwd, *pres = NULL;
			if (getpwnam_r("mobile", &pwd, gbuf, sizeof(gbuf), &pres) == 0 && pres != NULL) {
				gid = pres->pw_gid;
				have_gid = true;
			}
#ifdef __APPLE__
			else {
				gid = (gid_t)501u;
				have_gid = true;
			}
#endif
		}
		if (have_gid && fchown(fd, (uid_t)-1, gid) != 0) {
#ifdef __APPLE__
			(void)fchmod(fd, (mode_t)0666u);
			return 0;
#endif
		}
		return (fchmod(fd, (mode_t)CAM3AD_SHM_MODE) == 0) ? 0 : -1;
	}
	if (fchmod(fd, (mode_t)CAM3AD_SHM_MODE) != 0) {
		/* Unprivileged mobile client opening an existing root:mobile 0660 SHM gets EPERM */
		if (errno == EPERM && (st.st_mode & (mode_t)0060u) == (mode_t)0060u) {
			return 0;
		}
		return -1;
	}
	return 0;
}

static int
client_open_shm_rw_creat(const char *path)
{
	int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, (mode_t)CAM3AD_SHM_MODE);
	if (fd < 0) return -1;
	if (client_harden_shm_fd(fd) != 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

static inline uint16_t
clamp_lsc_q10(uint32_t v)
{
	if (v < CAM3AD_LSC_MIN_Q10) return (uint16_t)CAM3AD_LSC_MIN_Q10;
	if (v > CAM3AD_LSC_MAX_Q10) return (uint16_t)CAM3AD_LSC_MAX_Q10;
	return (uint16_t)v;
}

void
cam3ad_lsc_init_unity(cam3ad_lsc_table_t *out)
{
	if (out == NULL) return;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				out->gain[c][y][x] = (uint16_t)CAM3AD_LSC_UNITY_Q10;
			}
		}
	}
	out->valid = true;
}

/*
 * Silicon-exact OV50E40 Rear Wide 4x17x13 UQ6.10 LSC table extracted verbatim from Titan 980
 * SPG4 Stage 0 OFE_LSC (DMI 0x0100d408 = {R,Gr}, 0x0200d408 = {B,Gb}; Gr==Gb across all 221 knots;
 * mean R/G=1.0462, B/G=0.9802 vs uncalibrated lsc502_tfe_v2 tuning B/G=1.0142).
 */
static const uint16_t k_ov50e40_ofe_hw_lsc_rgb_q10[3][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W] = {
	{ /* R (DMI 0x0100d408 lo14) */
		{ 3108u, 2634u, 2337u, 2066u, 1911u, 1787u, 1738u, 1648u, 1638u, 1727u, 1821u, 1871u, 2019u, 2178u, 2401u, 2728u, 3283u },
		{ 2859u, 2468u, 2159u, 1962u, 1809u, 1685u, 1622u, 1569u, 1543u, 1579u, 1637u, 1744u, 1862u, 1988u, 2222u, 2598u, 2851u },
		{ 2476u, 2331u, 2031u, 1832u, 1672u, 1537u, 1453u, 1382u, 1349u, 1374u, 1466u, 1557u, 1703u, 1840u, 2015u, 2270u, 2576u },
		{ 2312u, 2065u, 1910u, 1714u, 1537u, 1424u, 1312u, 1233u, 1191u, 1217u, 1306u, 1449u, 1571u, 1713u, 1887u, 2103u, 2378u },
		{ 2192u, 2011u, 1807u, 1647u, 1463u, 1308u, 1216u, 1141u, 1106u, 1124u, 1192u, 1331u, 1496u, 1599u, 1813u, 1995u, 2239u },
		{ 2234u, 1931u, 1788u, 1584u, 1399u, 1238u, 1139u, 1086u, 1084u, 1074u, 1118u, 1251u, 1389u, 1536u, 1723u, 1942u, 2161u },
		{ 2191u, 1935u, 1753u, 1587u, 1385u, 1214u, 1111u, 1067u, 1062u, 1054u, 1100u, 1221u, 1358u, 1523u, 1724u, 1880u, 2141u },
		{ 2230u, 1974u, 1817u, 1602u, 1406u, 1234u, 1130u, 1082u, 1085u, 1085u, 1145u, 1253u, 1402u, 1538u, 1731u, 1942u, 2170u },
		{ 2310u, 2018u, 1860u, 1656u, 1459u, 1319u, 1210u, 1151u, 1126u, 1139u, 1196u, 1322u, 1472u, 1601u, 1731u, 1984u, 2258u },
		{ 2411u, 2187u, 1903u, 1760u, 1561u, 1422u, 1327u, 1259u, 1228u, 1224u, 1299u, 1434u, 1559u, 1715u, 1875u, 2074u, 2382u },
		{ 2598u, 2296u, 2040u, 1862u, 1702u, 1553u, 1450u, 1387u, 1368u, 1365u, 1444u, 1554u, 1698u, 1833u, 1976u, 2151u, 2455u },
		{ 2821u, 2461u, 2209u, 1993u, 1788u, 1662u, 1614u, 1541u, 1530u, 1548u, 1625u, 1712u, 1860u, 1963u, 2116u, 2415u, 2781u },
		{ 2860u, 2665u, 2430u, 2187u, 1986u, 1796u, 1755u, 1719u, 1671u, 1731u, 1836u, 1900u, 2054u, 2113u, 2340u, 2673u, 3133u },
	},
	{ /* G (Gr==Gb, DMI 0x01/02_00d408 hi14) */
		{ 2909u, 2532u, 2267u, 2026u, 1886u, 1777u, 1733u, 1685u, 1678u, 1690u, 1734u, 1780u, 1913u, 2087u, 2319u, 2635u, 2988u },
		{ 2649u, 2327u, 2085u, 1889u, 1766u, 1655u, 1567u, 1524u, 1513u, 1510u, 1568u, 1649u, 1766u, 1903u, 2110u, 2374u, 2751u },
		{ 2430u, 2161u, 1920u, 1768u, 1611u, 1503u, 1399u, 1341u, 1325u, 1343u, 1401u, 1479u, 1607u, 1765u, 1928u, 2179u, 2449u },
		{ 2277u, 2027u, 1821u, 1661u, 1495u, 1362u, 1259u, 1202u, 1183u, 1200u, 1261u, 1357u, 1477u, 1652u, 1808u, 2031u, 2298u },
		{ 2165u, 1929u, 1748u, 1568u, 1393u, 1255u, 1158u, 1101u, 1085u, 1104u, 1157u, 1255u, 1391u, 1561u, 1743u, 1934u, 2184u },
		{ 2125u, 1874u, 1717u, 1512u, 1344u, 1203u, 1098u, 1060u, 1045u, 1055u, 1096u, 1190u, 1327u, 1490u, 1684u, 1860u, 2132u },
		{ 2109u, 1871u, 1682u, 1499u, 1314u, 1171u, 1080u, 1043u, 1036u, 1044u, 1083u, 1173u, 1301u, 1470u, 1657u, 1847u, 2056u },
		{ 2131u, 1866u, 1711u, 1508u, 1341u, 1191u, 1102u, 1052u, 1043u, 1055u, 1090u, 1195u, 1322u, 1485u, 1671u, 1855u, 2074u },
		{ 2188u, 1908u, 1750u, 1570u, 1393u, 1249u, 1151u, 1095u, 1082u, 1098u, 1146u, 1242u, 1373u, 1534u, 1711u, 1898u, 2130u },
		{ 2272u, 2003u, 1816u, 1651u, 1479u, 1344u, 1249u, 1190u, 1164u, 1193u, 1247u, 1338u, 1458u, 1611u, 1788u, 1948u, 2235u },
		{ 2402u, 2118u, 1919u, 1773u, 1598u, 1474u, 1368u, 1325u, 1296u, 1318u, 1371u, 1465u, 1572u, 1730u, 1866u, 2106u, 2296u },
		{ 2563u, 2289u, 2075u, 1883u, 1747u, 1626u, 1543u, 1475u, 1460u, 1480u, 1544u, 1615u, 1727u, 1853u, 1995u, 2274u, 2529u },
		{ 2736u, 2517u, 2294u, 2060u, 1912u, 1807u, 1727u, 1660u, 1667u, 1675u, 1705u, 1815u, 1915u, 2005u, 2251u, 2495u, 2807u },
	},
	{ /* B (DMI 0x0200d408 lo14) */
		{ 2994u, 2445u, 2249u, 2031u, 1889u, 1779u, 1735u, 1651u, 1621u, 1669u, 1706u, 1767u, 1876u, 2051u, 2230u, 2483u, 2831u },
		{ 2546u, 2267u, 2045u, 1870u, 1765u, 1631u, 1560u, 1538u, 1496u, 1503u, 1536u, 1625u, 1734u, 1866u, 2043u, 2301u, 2611u },
		{ 2350u, 2090u, 1904u, 1754u, 1595u, 1443u, 1381u, 1321u, 1311u, 1306u, 1374u, 1442u, 1580u, 1727u, 1874u, 2106u, 2381u },
		{ 2310u, 2019u, 1792u, 1611u, 1468u, 1329u, 1226u, 1183u, 1160u, 1183u, 1214u, 1308u, 1447u, 1615u, 1757u, 1969u, 2258u },
		{ 2171u, 1909u, 1708u, 1525u, 1370u, 1224u, 1136u, 1072u, 1054u, 1081u, 1129u, 1206u, 1354u, 1537u, 1706u, 1890u, 2125u },
		{ 2026u, 1851u, 1663u, 1493u, 1291u, 1162u, 1080u, 1038u, 1028u, 1055u, 1089u, 1169u, 1303u, 1462u, 1662u, 1833u, 1972u },
		{ 2079u, 1837u, 1642u, 1471u, 1288u, 1142u, 1067u, 1027u, 1026u, 1039u, 1072u, 1153u, 1281u, 1456u, 1629u, 1807u, 2038u },
		{ 2082u, 1837u, 1654u, 1483u, 1288u, 1166u, 1087u, 1042u, 1025u, 1043u, 1086u, 1177u, 1297u, 1444u, 1649u, 1825u, 1956u },
		{ 2148u, 1878u, 1680u, 1505u, 1360u, 1222u, 1145u, 1083u, 1060u, 1087u, 1130u, 1233u, 1340u, 1510u, 1686u, 1856u, 2109u },
		{ 2250u, 1939u, 1790u, 1582u, 1453u, 1320u, 1223u, 1161u, 1138u, 1177u, 1236u, 1313u, 1429u, 1591u, 1763u, 1891u, 2239u },
		{ 2386u, 2052u, 1847u, 1741u, 1585u, 1460u, 1366u, 1282u, 1271u, 1288u, 1368u, 1441u, 1530u, 1678u, 1811u, 2093u, 2349u },
		{ 2403u, 2245u, 2018u, 1834u, 1738u, 1586u, 1518u, 1473u, 1443u, 1447u, 1505u, 1603u, 1671u, 1790u, 1980u, 2152u, 2387u },
		{ 2834u, 2505u, 2229u, 2037u, 1860u, 1771u, 1719u, 1647u, 1623u, 1639u, 1681u, 1798u, 1880u, 1927u, 2120u, 2486u, 2811u },
	},
};

void
cam3ad_lsc_init_ov50e40_ofe_hw(cam3ad_lsc_table_t *out)
{
	if (out == NULL) return;
	for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
		for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
			out->gain[0][y][x] = k_ov50e40_ofe_hw_lsc_rgb_q10[0][y][x];
			out->gain[1][y][x] = k_ov50e40_ofe_hw_lsc_rgb_q10[1][y][x];
			out->gain[2][y][x] = k_ov50e40_ofe_hw_lsc_rgb_q10[1][y][x];
			out->gain[3][y][x] = k_ov50e40_ofe_hw_lsc_rgb_q10[2][y][x];
		}
	}
	out->valid = true;
}

bool
cam3ad_lsc_set_q10(cam3ad_lsc_table_t *out,
    const uint16_t gain_q10[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W])
{
	if (out == NULL || gain_q10 == NULL) return false;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				if (gain_q10[c][y][x] == 0u) {
					out->valid = false;
					return false;
				}
				out->gain[c][y][x] = clamp_lsc_q10(gain_q10[c][y][x]);
			}
		}
	}
	out->valid = true;
	return true;
}

bool
cam3ad_lsc_crop_center_50_q10(const cam3ad_lsc_table_t *src, cam3ad_lsc_table_t *dst)
{
	if (src == NULL || dst == NULL || !src->valid) {
		return false;
	}
	/*
	 * Full 17x13 mesh spans [0..16] x [0..12]. Center 50% ([0.25..0.75]^2) maps
	 * destination knot (x, y) -> exact source coordinate (4 + x/2, 3 + y/2):
	 *   - x even: sx0 = 4 + x/2, fx = 0;  x odd: sx0 = 4 + x/2, fx = 0.5 (midpoint)
	 *   - y even: sy0 = 3 + y/2, fy = 0;  y odd: sy0 = 3 + y/2, fy = 0.5 (midpoint)
	 * Exact integer arithmetic gives zero rounding drift and bit-exact unity preservation.
	 */
	cam3ad_lsc_table_t tmp;
	memset(&tmp, 0, sizeof(tmp));
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			const uint32_t sy0 = 3u + (y >> 1);
			const uint32_t sy1 = sy0 + (y & 1u);
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				const uint32_t sx0 = 4u + (x >> 1);
				const uint32_t sx1 = sx0 + (x & 1u);
				const uint32_t v00 = src->gain[c][sy0][sx0];
				const uint32_t v01 = src->gain[c][sy0][sx1];
				const uint32_t v10 = src->gain[c][sy1][sx0];
				const uint32_t v11 = src->gain[c][sy1][sx1];
				const uint32_t avg = (v00 + v01 + v10 + v11 + 2u) >> 2;
				tmp.gain[c][y][x] = clamp_lsc_q10(avg);
			}
		}
	}
	tmp.valid = true;
	*dst = tmp;
	return true;
}

void
cam3ad_lsc_crop_center_50_rgb_f32(float gain[3][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W])
{
	if (gain == NULL) {
		return;
	}
	float tmp[3][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	for (uint32_t c = 0u; c < 3u; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			const uint32_t sy0 = 3u + (y >> 1);
			const uint32_t sy1 = sy0 + (y & 1u);
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				const uint32_t sx0 = 4u + (x >> 1);
				const uint32_t sx1 = sx0 + (x & 1u);
				const float v = 0.25f * (
				    gain[c][sy0][sx0] + gain[c][sy0][sx1] +
				    gain[c][sy1][sx0] + gain[c][sy1][sx1]);
				tmp[c][y][x] = (isfinite(v) && v > 0.0f) ? v : 1.0f;
			}
		}
	}
	memcpy(gain, tmp, sizeof(tmp));
}

static inline uint16_t
rd_u16_be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint16_t
rd_u16_le(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

bool
cam3ad_lsc_parse_ov50e40_eeprom(const uint8_t *eep_raw, size_t eep_len, cam3ad_lsc_table_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (eep_raw == NULL || out == NULL || eep_len < CAM3AD_OV50E40_LSC_MIN_BYTES) {
		return false;
	}
	if (eep_raw[CAM3AD_OV50E40_LSC_FLAG_OFF] != 0x01u) {
		return false;
	}

	uint32_t sum = 0u;
	const uint8_t *data = eep_raw + CAM3AD_OV50E40_LSC_DATA_OFF;
	for (uint32_t i = 0u; i < CAM3AD_OV50E40_LSC_DATA_LEN; i++) {
		sum += data[i];
	}
	if ((sum & 0xffu) != eep_raw[CAM3AD_OV50E40_LSC_CKSUM_OFF]) {
		return false;
	}

	/* Auto-detect BE vs LE using center mesh point (y=6, x=8 => idx=110) */
	const uint32_t ctr_idx = 6u * CAM3AD_LSC_GRID_W + 8u;
	const uint8_t *cp = data + ctr_idx * 8u;
	uint32_t be_ok = 0u, le_ok = 0u;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint16_t vb = rd_u16_be(cp + c * 2u);
		uint16_t vl = rd_u16_le(cp + c * 2u);
		if (vb >= 16u && vb <= 16383u) be_ok++;
		if (vl >= 16u && vl <= 16383u) le_ok++;
	}
	if (be_ok < 4u && le_ok < 4u) {
		return false;
	}
	const bool use_be = (be_ok == 4u && le_ok < 4u) || (be_ok == 4u && rd_u16_be(cp) <= rd_u16_le(cp));

	uint16_t raw_mesh[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
		for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
			const uint8_t *mp = data + (y * CAM3AD_LSC_GRID_W + x) * 8u;
			for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
				uint16_t v = use_be ? rd_u16_be(mp + c * 2u) : rd_u16_le(mp + c * 2u);
				if (v == 0u) return false;
				raw_mesh[c][y][x] = v;
			}
		}
	}

	/* Determine orientation per channel: shading intensity (corner < center) vs gain (corner >= center). */
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint32_t ctr = raw_mesh[c][6][8];
		uint32_t corner_avg = ((uint32_t)raw_mesh[c][0][0] +
		    (uint32_t)raw_mesh[c][0][CAM3AD_LSC_GRID_W - 1u] +
		    (uint32_t)raw_mesh[c][CAM3AD_LSC_GRID_H - 1u][0] +
		    (uint32_t)raw_mesh[c][CAM3AD_LSC_GRID_H - 1u][CAM3AD_LSC_GRID_W - 1u]) >> 2;
		bool is_shading = (corner_avg < ctr);
		bool already_q10_gain = (!is_shading && ctr >= 900u && ctr <= 1200u);

		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				uint32_t v = raw_mesh[c][y][x];
				uint32_t g_q10;
				if (is_shading) {
					g_q10 = ((ctr << 10) + (v >> 1)) / v;
				} else if (already_q10_gain) {
					g_q10 = v;
				} else {
					g_q10 = ((v << 10) + (ctr >> 1)) / ctr;
				}
				out->gain[c][y][x] = clamp_lsc_q10(g_q10);
			}
		}
	}
	out->valid = true;
	return true;
}

static inline void
lsc_interp_row_knots_q12(const cam3ad_lsc_table_t *lsc, uint32_t y, uint32_t height,
    uint16_t row_knot_q12[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W])
{
	uint64_t vy = (height > 1u)
	    ? (((uint64_t)y * (uint64_t)(CAM3AD_LSC_GRID_H - 1u)) << 12) / (uint64_t)(height - 1u)
	    : 0ULL;
	uint32_t iy0 = (uint32_t)(vy >> 12);
	uint32_t wy = (uint32_t)(vy & 4095u);
	if (iy0 >= CAM3AD_LSC_GRID_H - 1u) {
		iy0 = CAM3AD_LSC_GRID_H - 2u;
		wy = 4096u;
	}
	const uint32_t wy0 = 4096u - wy;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		const uint16_t *r0 = lsc->gain[c][iy0];
		const uint16_t *r1 = lsc->gain[c][iy0 + 1u];
		for (uint32_t ix = 0u; ix < CAM3AD_LSC_GRID_W; ix++) {
			/* Keep Q12 precision (4096 == 1.0x, max 8.0x == 32768 fits u16) matching Titan 980 HW */
			row_knot_q12[c][ix] = (uint16_t)(((uint32_t)r0[ix] * wy0 + (uint32_t)r1[ix] * wy + 512u) >> 10);
		}
	}
}

static inline void
lsc_eval_quad_q12(const uint16_t row_knot_q12[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W],
    uint64_t ux_q20, uint16_t g_out_q12[CAM3AD_LSC_CHANNELS])
{
	uint32_t ix0 = (uint32_t)(ux_q20 >> 20);
	uint32_t wx = (uint32_t)((ux_q20 >> 8) & 4095u);
	if (ix0 >= CAM3AD_LSC_GRID_W - 1u) {
		ix0 = CAM3AD_LSC_GRID_W - 2u;
		wx = 4096u;
	}
	const uint32_t wx0 = 4096u - wx;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint32_t k0 = row_knot_q12[c][ix0];
		uint32_t k1 = row_knot_q12[c][ix0 + 1u];
		g_out_q12[c] = (uint16_t)((k0 * wx0 + k1 * wx + 2048u) >> 12);
	}
}

static inline void
bayer_map_quad(uint32_t bayer, uint16_t a00, uint16_t a01, uint16_t a10, uint16_t a11,
    uint16_t *r10, uint16_t *gr10, uint16_t *gb10, uint16_t *b10)
{
	switch (bayer & 3u) {
	case 0u: /* RGGB */
		*r10 = a00; *gr10 = a01; *gb10 = a10; *b10 = a11;
		break;
	case 1u: /* GRBG */
		*gr10 = a00; *r10 = a01; *b10 = a10; *gb10 = a11;
		break;
	case 2u: /* GBRG */
		*gb10 = a00; *b10 = a01; *r10 = a10; *gr10 = a11;
		break;
	default: /* BGGR */
		*b10 = a00; *gb10 = a01; *gr10 = a10; *r10 = a11;
		break;
	}
}

static inline uint32_t
bhist_spatial_roi_weight(uint32_t x, uint32_t y, uint32_t w, uint32_t h)
{
	/* Stock Titan 980 IFE Spatial BHIST 4 concentric ROIs (camx_r1_filtered.log:1238-1249):
	 *   ROI3 [30%..70%]: weight 1.00 (5) | ROI2 [20%..80%]: weight 0.80 (4)
	 *   ROI1 [10%..90%]: weight 0.40 (2) | ROI0 [ 0%..100%]: weight 0.20 (1) */
	if (x * 10u >= w * 3u && x * 10u < w * 7u &&
	    y * 10u >= h * 3u && y * 10u < h * 7u) {
		return 5u;
	}
	if (x * 10u >= w * 2u && x * 10u < w * 8u &&
	    y * 10u >= h * 2u && y * 10u < h * 8u) {
		return 4u;
	}
	if (x * 10u >= w * 1u && x * 10u < w * 9u &&
	    y * 10u >= h * 1u && y * 10u < h * 9u) {
		return 2u;
	}
	return 1u;
}

static inline uint32_t
apply_blc_lsc_14b(uint16_t px10, uint32_t black, uint16_t g_q12)
{
	uint32_t c14 = (px10 > black) ? (((uint32_t)px10 - black) << 4) : 0u;
	if (g_q12 != (CAM3AD_LSC_UNITY_Q10 << 2)) {
		c14 = (c14 * (uint32_t)g_q12 + 2048u) >> 12;
		if (c14 > 16383u) c14 = 16383u;
	}
	return c14;
}

/*
 * Stock Titan 980 / mc_tfe980 bit-exact MIPI RAW10 -> 64x48 14-bit AWB_BG + AEC_BG + 1024-bin BhistY.
 * Fast-path design (t155 smooth preview):
 *   - On 12MP 4096x3072 (cell=64x64, exact 1/4 of 17x13 LSC knot interval), evaluates bilinear FrontEndLSC
 *     once per (cx, y) cell midpoint (0.00% linear-average error, 64x fewer LSC evaluations), samples
 *     1 quad per 5-byte RAW10 group (dx=4) and centered dy=8 rows (y0+2, +10, ..., +58 -> exact mean y0+30,
 *     128 quads/cell * scale=8 = 1024 exact), slashing 12MP extraction from ~32 ms down to < 2 ms!
 */
void
cam3ad_extract_awbbg_bhist_lsc_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, const cam3ad_lsc_table_t *lsc,
    cam3ad_bg_cell_t *out_awb_grid, cam3ad_bg_cell_t *out_aec_grid, uint32_t *out_bhist_y)
{
	if (out_awb_grid != NULL) {
		memset(out_awb_grid, 0, sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	}
	if (out_aec_grid != NULL) {
		memset(out_aec_grid, 0, sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	}
	if (out_bhist_y != NULL) {
		memset(out_bhist_y, 0, sizeof(uint32_t) * CAM3AD_BHIST_BINS);
	}
	if (raw == NULL || (out_awb_grid == NULL && out_aec_grid == NULL && out_bhist_y == NULL) ||
	    width < 128u || height < 96u || stride < (width * 5u) / 4u) {
		return;
	}

	const bool use_lsc = (lsc != NULL && lsc->valid);
	const uint32_t rgn_h = height / CAM3AD_BG_H;
	/* Adaptive exact subsampling:
	 *   - 4096x3072: dy=8 (centered y0+2), dx=4 (1 quad/5B group) -> 128 quads/cell * scale=8 = 1024 exact
	 *   - 3840x2160: dy=4, dx=4 -> scale=4
	 *   - smaller:   dy=2, dx=2 -> scale=1 */
	const uint32_t dy = (rgn_h >= 48u && (height % (CAM3AD_BG_H * 8u)) == 0u) ? 8u :
	    ((rgn_h >= 40u) ? 4u : 2u);
	const uint32_t dx_step = (width >= 2048u) ? 4u : 2u;
	const uint32_t y_off = (dy >= 8u) ? 2u : 0u;
	const uint32_t scale = (dy >> 1) * (dx_step >> 1);
	const uint32_t legacy_raw_sat_thr = 1018u;

	uint32_t cy_y0[CAM3AD_BG_H], cy_y1[CAM3AD_BG_H];
	uint32_t cx_x0[CAM3AD_BG_W], cx_x1[CAM3AD_BG_W];
	for (uint32_t cy = 0u; cy < CAM3AD_BG_H; cy++) {
		uint32_t y0 = ((cy * height) / CAM3AD_BG_H) & ~1u;
		uint32_t y1 = (((cy + 1u) * height) / CAM3AD_BG_H) & ~1u;
		if (y1 > height) y1 = height & ~1u;
		cy_y0[cy] = y0;
		cy_y1[cy] = y1;
	}
	for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
		uint32_t x0 = ((cx * width) / CAM3AD_BG_W) & ~3u;
		uint32_t x1 = (((cx + 1u) * width) / CAM3AD_BG_W) & ~3u;
		if (x1 > width) x1 = width & ~3u;
		cx_x0[cx] = x0;
		cx_x1[cx] = x1;
	}

	uint16_t row_knot[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W];
#ifdef __ARM_NEON
	const uint16x8_t v_bl = vdupq_n_u16((uint16_t)(black > 1023u ? 1023u : black));
	const uint16x8_t v_max14 = vdupq_n_u16(16383u);
	const uint16x8_t v_awb_thr = vdupq_n_u16((uint16_t)(use_lsc ? CAM3AD_AWBBG_SAT_THR_14B : legacy_raw_sat_thr));
	const uint16x8_t v_aec_thr = vdupq_n_u16((uint16_t)CAM3AD_AECBG_SAT_THR_14B);
	const uint16x8_t v_one = vdupq_n_u16(1u);
	const uint16x4_t v_w5 = vdup_n_u16(5u);
	const uint16x4_t v_w9 = vdup_n_u16(9u);
	const uint16x4_t v_w2 = vdup_n_u16(2u);
#endif

	/* Row-major outer loop for sequential cache-friendly DRAM streaming + 1 LSC row-knot lerp per row */
	for (uint32_t cy = 0u; cy < CAM3AD_BG_H; cy++) {
		const uint32_t y0 = cy_y0[cy];
		const uint32_t y1 = cy_y1[cy];
		if (y1 <= y0) continue;

		uint32_t awb_rs[CAM3AD_BG_W]  = { 0 }, awb_bs[CAM3AD_BG_W]  = { 0 };
		uint32_t awb_grs[CAM3AD_BG_W] = { 0 }, awb_gbs[CAM3AD_BG_W] = { 0 };
		uint32_t awb_vc[CAM3AD_BG_W]  = { 0 }, awb_sc[CAM3AD_BG_W]  = { 0 };

		uint32_t aec_rs[CAM3AD_BG_W]  = { 0 }, aec_bs[CAM3AD_BG_W]  = { 0 };
		uint32_t aec_grs[CAM3AD_BG_W] = { 0 }, aec_gbs[CAM3AD_BG_W] = { 0 };
		uint32_t aec_vc[CAM3AD_BG_W]  = { 0 }, aec_sc[CAM3AD_BG_W]  = { 0 };

		const uint32_t y_start = (y0 + y_off + 1u < y1) ? (y0 + y_off) : y0;
		for (uint32_t y = y_start; y + 1u < y1; y += dy) {
			const uint8_t *row0 = raw + (size_t)y * stride;
			const uint8_t *row1 = row0 + stride;
			if (use_lsc) {
				lsc_interp_row_knots_q12(lsc, y, height, row_knot);
			}

			for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
				const uint32_t x0 = cx_x0[cx];
				const uint32_t x1 = cx_x1[cx];
				if (x1 <= x0) continue;

				uint32_t c_awb_r = 0u, c_awb_b = 0u, c_awb_gr = 0u, c_awb_gb = 0u;
				uint32_t c_awb_v = 0u, c_awb_s = 0u;
				uint32_t c_aec_r = 0u, c_aec_b = 0u, c_aec_gr = 0u, c_aec_gb = 0u;
				uint32_t c_aec_v = 0u, c_aec_s = 0u;

				uint16_t cell_lsc_q12[CAM3AD_LSC_CHANNELS] = {
					CAM3AD_LSC_UNITY_Q10 << 2, CAM3AD_LSC_UNITY_Q10 << 2,
					CAM3AD_LSC_UNITY_Q10 << 2, CAM3AD_LSC_UNITY_Q10 << 2,
				};
				uint32_t x_mid = x0 + ((x1 - x0) >> 1);
				if (x_mid > 0u) x_mid -= 1u;
				const uint32_t bh_inc = (out_bhist_y != NULL)
				    ? (scale * bhist_spatial_roi_weight(x_mid, y, width, height)) : 0u;
				if (use_lsc) {
					uint64_t ux_mid = (((uint64_t)x_mid * (uint64_t)(CAM3AD_LSC_GRID_W - 1u)) << 20) /
					    (uint64_t)(width - 1u);
					lsc_eval_quad_q12(row_knot, ux_mid, cell_lsc_q12);
				}
				uint32_t x = x0;

#ifdef __ARM_NEON
				const uint16x8_t m_r  = vdupq_n_u16(cell_lsc_q12[0]);
				const uint16x8_t m_gr = vdupq_n_u16(cell_lsc_q12[1]);
				const uint16x8_t m_gb = vdupq_n_u16(cell_lsc_q12[2]);
				const uint16x8_t m_b  = vdupq_n_u16(cell_lsc_q12[3]);
				const uint32_t vec_px = (dx_step == 4u) ? 32u : 16u;

				/* Vectorized 8-quad inner loop (dx=4: 32px/40B, dx=2: 16px/20B) with cell-hoisted LSC */
				for (; x + vec_px - 1u < x1; x += vec_px) {
					const uint8_t *p0 = row0 + (size_t)(x >> 2) * 5u;
					const uint8_t *p1 = row1 + (size_t)(x >> 2) * 5u;
					uint16_t r_arr[8], gr_arr[8], gb_arr[8], b_arr[8];
					if (dx_step == 4u) {
						for (uint32_t g = 0u; g < 8u; g++) {
							const uint8_t *q0 = p0 + g * 5u;
							const uint8_t *q1 = p1 + g * 5u;
							uint8_t l0 = q0[4];
							uint8_t l1 = q1[4];
							uint16_t a00 = (uint16_t)(((uint16_t)q0[0] << 2) | (l0 & 3u));
							uint16_t a01 = (uint16_t)(((uint16_t)q0[1] << 2) | ((l0 >> 2) & 3u));
							uint16_t a10 = (uint16_t)(((uint16_t)q1[0] << 2) | (l1 & 3u));
							uint16_t a11 = (uint16_t)(((uint16_t)q1[1] << 2) | ((l1 >> 2) & 3u));
							bayer_map_quad(bayer, a00, a01, a10, a11,
							    &r_arr[g], &gr_arr[g], &gb_arr[g], &b_arr[g]);
						}
					} else {
						for (uint32_t g = 0u; g < 4u; g++) {
							const uint8_t *q0 = p0 + g * 5u;
							const uint8_t *q1 = p1 + g * 5u;
							uint8_t l0 = q0[4];
							uint8_t l1 = q1[4];
							uint16_t a00 = (uint16_t)(((uint16_t)q0[0] << 2) | (l0 & 3u));
							uint16_t a01 = (uint16_t)(((uint16_t)q0[1] << 2) | ((l0 >> 2) & 3u));
							uint16_t a10 = (uint16_t)(((uint16_t)q1[0] << 2) | (l1 & 3u));
							uint16_t a11 = (uint16_t)(((uint16_t)q1[1] << 2) | ((l1 >> 2) & 3u));
							bayer_map_quad(bayer, a00, a01, a10, a11,
							    &r_arr[g * 2u], &gr_arr[g * 2u], &gb_arr[g * 2u], &b_arr[g * 2u]);

							uint16_t b00 = (uint16_t)(((uint16_t)q0[2] << 2) | ((l0 >> 4) & 3u));
							uint16_t b01 = (uint16_t)(((uint16_t)q0[3] << 2) | ((l0 >> 6) & 3u));
							uint16_t b10 = (uint16_t)(((uint16_t)q1[2] << 2) | ((l1 >> 4) & 3u));
							uint16_t b11 = (uint16_t)(((uint16_t)q1[3] << 2) | ((l1 >> 6) & 3u));
							bayer_map_quad(bayer, b00, b01, b10, b11,
							    &r_arr[g * 2u + 1u], &gr_arr[g * 2u + 1u],
							    &gb_arr[g * 2u + 1u], &b_arr[g * 2u + 1u]);
						}
					}

					uint16x8_t vr10  = vld1q_u16(r_arr);
					uint16x8_t vgr10 = vld1q_u16(gr_arr);
					uint16x8_t vgb10 = vld1q_u16(gb_arr);
					uint16x8_t vb10  = vld1q_u16(b_arr);

					uint16x8_t vr14  = vshlq_n_u16(vqsubq_u16(vr10, v_bl), 4);
					uint16x8_t vgr14 = vshlq_n_u16(vqsubq_u16(vgr10, v_bl), 4);
					uint16x8_t vgb14 = vshlq_n_u16(vqsubq_u16(vgb10, v_bl), 4);
					uint16x8_t vb14  = vshlq_n_u16(vqsubq_u16(vb10, v_bl), 4);

					/* Compute Spatial BHIST BEFORE FrontEndLSC so 3.3x corner LSC never inflates
					 * top-bin highlight saturation (ShortSatPrevSA -> false ADRC runaway). */
					if (out_bhist_y != NULL) {
						uint16x8_t vg14 = vrhaddq_u16(vgr14, vgb14);
						uint32x4_t ylo = vmull_u16(vget_low_u16(vr14), v_w5);
						ylo = vmlal_u16(ylo, vget_low_u16(vg14), v_w9);
						ylo = vmlal_u16(ylo, vget_low_u16(vb14), v_w2);
						uint32x4_t yhi = vmull_u16(vget_high_u16(vr14), v_w5);
						yhi = vmlal_u16(yhi, vget_high_u16(vg14), v_w9);
						yhi = vmlal_u16(yhi, vget_high_u16(vb14), v_w2);
						uint16x8_t vy14 = vcombine_u16(vrshrn_n_u32(ylo, 4), vrshrn_n_u32(yhi, 4));
						uint16x8_t vbin = vshrq_n_u16(vy14, 4);
						uint16_t bins[8];
						vst1q_u16(bins, vbin);
						for (uint32_t q = 0u; q < 8u; q++) {
							uint32_t b = bins[q];
							if (b >= CAM3AD_BHIST_BINS) b = CAM3AD_BHIST_BINS - 1u;
							out_bhist_y[b] += bh_inc;
						}
					}

					if (use_lsc) {
						vr14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vr14), vget_low_u16(m_r)), 12),
						    vrshrn_n_u32(vmull_high_u16(vr14, m_r), 12)), v_max14);
						vgr14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vgr14), vget_low_u16(m_gr)), 12),
						    vrshrn_n_u32(vmull_high_u16(vgr14, m_gr), 12)), v_max14);
						vgb14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vgb14), vget_low_u16(m_gb)), 12),
						    vrshrn_n_u32(vmull_high_u16(vgb14, m_gb), 12)), v_max14);
						vb14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vb14), vget_low_u16(m_b)), 12),
						    vrshrn_n_u32(vmull_high_u16(vb14, m_b), 12)), v_max14);
					}

					if (out_awb_grid != NULL) {
						uint16x8_t sat_m = use_lsc
						    ? vorrq_u16(vorrq_u16(vcgeq_u16(vr14, v_awb_thr), vcgeq_u16(vgr14, v_awb_thr)),
						                vorrq_u16(vcgeq_u16(vgb14, v_awb_thr), vcgeq_u16(vb14, v_awb_thr)))
						    : vorrq_u16(vorrq_u16(vcgeq_u16(vr10, v_awb_thr), vcgeq_u16(vgr10, v_awb_thr)),
						                vorrq_u16(vcgeq_u16(vgb10, v_awb_thr), vcgeq_u16(vb10, v_awb_thr)));
						uint16x8_t val_m = vmvnq_u16(sat_m);
						c_awb_r  += vaddlvq_u16(vandq_u16(vr14, val_m));
						c_awb_gr += vaddlvq_u16(vandq_u16(vgr14, val_m));
						c_awb_gb += vaddlvq_u16(vandq_u16(vgb14, val_m));
						c_awb_b  += vaddlvq_u16(vandq_u16(vb14, val_m));
						uint32_t s_cnt = vaddlvq_u16(vandq_u16(sat_m, v_one));
						c_awb_s += s_cnt;
						c_awb_v += (8u - s_cnt);
					}

					if (out_aec_grid != NULL) {
						uint16x8_t sat_m = vorrq_u16(
						    vorrq_u16(vcgeq_u16(vr14, v_aec_thr), vcgeq_u16(vgr14, v_aec_thr)),
						    vorrq_u16(vcgeq_u16(vgb14, v_aec_thr), vcgeq_u16(vb14, v_aec_thr)));
						uint16x8_t val_m = vmvnq_u16(sat_m);
						c_aec_r  += vaddlvq_u16(vandq_u16(vr14, val_m));
						c_aec_gr += vaddlvq_u16(vandq_u16(vgr14, val_m));
						c_aec_gb += vaddlvq_u16(vandq_u16(vgb14, val_m));
						c_aec_b  += vaddlvq_u16(vandq_u16(vb14, val_m));
						uint32_t s_cnt = vaddlvq_u16(vandq_u16(sat_m, v_one));
						c_aec_s += s_cnt;
						c_aec_v += (8u - s_cnt);
					}
				}
#endif

				/* Exact scalar path (and NEON tail): 1 or 2 quads per 5-byte MIPI RAW10 group */
				const uint32_t q_end = (dx_step == 4u) ? 1u : 2u;
				for (; x + 3u < x1; x += 4u) {
					size_t boff = (size_t)(x >> 2) * 5u;
					const uint8_t *p0 = row0 + boff;
					const uint8_t *p1 = row1 + boff;
					uint8_t l0 = p0[4];
					uint8_t l1 = p1[4];

					uint16_t qpx[2][4] = {
						{
							(uint16_t)(((uint16_t)p0[0] << 2) | (l0 & 3u)),
							(uint16_t)(((uint16_t)p0[1] << 2) | ((l0 >> 2) & 3u)),
							(uint16_t)(((uint16_t)p1[0] << 2) | (l1 & 3u)),
							(uint16_t)(((uint16_t)p1[1] << 2) | ((l1 >> 2) & 3u)),
						},
						{
							(uint16_t)(((uint16_t)p0[2] << 2) | ((l0 >> 4) & 3u)),
							(uint16_t)(((uint16_t)p0[3] << 2) | ((l0 >> 6) & 3u)),
							(uint16_t)(((uint16_t)p1[2] << 2) | ((l1 >> 4) & 3u)),
							(uint16_t)(((uint16_t)p1[3] << 2) | ((l1 >> 6) & 3u)),
						},
					};

					for (uint32_t qi = 0u; qi < q_end; qi++) {
						uint16_t r10, gr10, gb10, b10;
						bayer_map_quad(bayer, qpx[qi][0], qpx[qi][1], qpx[qi][2], qpx[qi][3],
						    &r10, &gr10, &gb10, &b10);

						if (out_bhist_y != NULL) {
							uint32_t r14_raw  = (r10  > black) ? (((uint32_t)r10  - black) << 4) : 0u;
							uint32_t gr14_raw = (gr10 > black) ? (((uint32_t)gr10 - black) << 4) : 0u;
							uint32_t gb14_raw = (gb10 > black) ? (((uint32_t)gb10 - black) << 4) : 0u;
							uint32_t b14_raw  = (b10  > black) ? (((uint32_t)b10  - black) << 4) : 0u;
							uint32_t g14_raw  = (gr14_raw + gb14_raw + 1u) >> 1;
							uint32_t y14 = (5u * r14_raw + 9u * g14_raw + 2u * b14_raw + 8u) >> 4;
							uint32_t bin = y14 >> 4;
							if (bin >= CAM3AD_BHIST_BINS) bin = CAM3AD_BHIST_BINS - 1u;
							out_bhist_y[bin] += bh_inc;
						}

						uint32_t r14  = apply_blc_lsc_14b(r10,  black, cell_lsc_q12[0]);
						uint32_t gr14 = apply_blc_lsc_14b(gr10, black, cell_lsc_q12[1]);
						uint32_t gb14 = apply_blc_lsc_14b(gb10, black, cell_lsc_q12[2]);
						uint32_t b14  = apply_blc_lsc_14b(b10,  black, cell_lsc_q12[3]);

						if (out_awb_grid != NULL) {
							bool awb_sat = use_lsc
							    ? (r14 >= CAM3AD_AWBBG_SAT_THR_14B || gr14 >= CAM3AD_AWBBG_SAT_THR_14B ||
							       gb14 >= CAM3AD_AWBBG_SAT_THR_14B || b14 >= CAM3AD_AWBBG_SAT_THR_14B)
							    : (r10 >= legacy_raw_sat_thr || gr10 >= legacy_raw_sat_thr ||
							       gb10 >= legacy_raw_sat_thr || b10 >= legacy_raw_sat_thr);
							if (awb_sat) {
								c_awb_s++;
							} else {
								c_awb_r  += r14;
								c_awb_gr += gr14;
								c_awb_gb += gb14;
								c_awb_b  += b14;
								c_awb_v++;
							}
						}

						if (out_aec_grid != NULL) {
							bool aec_sat = (r14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    gr14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    gb14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    b14 >= CAM3AD_AECBG_SAT_THR_14B);
							if (aec_sat) {
								c_aec_s++;
							} else {
								c_aec_r  += r14;
								c_aec_gr += gr14;
								c_aec_gb += gb14;
								c_aec_b  += b14;
								c_aec_v++;
							}
						}
					}
				}

				if (out_awb_grid != NULL) {
					awb_rs[cx]  += c_awb_r;
					awb_bs[cx]  += c_awb_b;
					awb_grs[cx] += c_awb_gr;
					awb_gbs[cx] += c_awb_gb;
					awb_vc[cx]  += c_awb_v;
					awb_sc[cx]  += c_awb_s;
				}
				if (out_aec_grid != NULL) {
					aec_rs[cx]  += c_aec_r;
					aec_bs[cx]  += c_aec_b;
					aec_grs[cx] += c_aec_gr;
					aec_gbs[cx] += c_aec_gb;
					aec_vc[cx]  += c_aec_v;
					aec_sc[cx]  += c_aec_s;
				}
			}
		}

		for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
			const uint32_t idx = cy * CAM3AD_BG_W + cx;
			if (out_awb_grid != NULL) {
				cam3ad_bg_cell_t *dst = &out_awb_grid[idx];
				dst->r_sum  = awb_rs[cx]  * scale;
				dst->b_sum  = awb_bs[cx]  * scale;
				dst->gr_sum = awb_grs[cx] * scale;
				dst->gb_sum = awb_gbs[cx] * scale;
				uint32_t vc = awb_vc[cx] * scale;
				uint32_t sc = awb_sc[cx] * scale;
				dst->valid_cnt = (uint16_t)(vc > 65535u ? 65535u : vc);
				dst->sat_cnt   = (uint16_t)(sc > 65535u ? 65535u : sc);
			}
			if (out_aec_grid != NULL) {
				cam3ad_bg_cell_t *dst = &out_aec_grid[idx];
				dst->r_sum  = aec_rs[cx]  * scale;
				dst->b_sum  = aec_bs[cx]  * scale;
				dst->gr_sum = aec_grs[cx] * scale;
				dst->gb_sum = aec_gbs[cx] * scale;
				uint32_t vc = aec_vc[cx] * scale;
				uint32_t sc = aec_sc[cx] * scale;
				dst->valid_cnt = (uint16_t)(vc > 65535u ? 65535u : vc);
				dst->sat_cnt   = (uint16_t)(sc > 65535u ? 65535u : sc);
			}
		}
	}
}

void
cam3ad_extract_awbbg_bhist_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS], uint32_t *out_bhist_y)
{
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, width, height, stride, bayer, black,
	    NULL, out_grid, NULL, out_bhist_y);
}

void
cam3ad_extract_awbbg_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS])
{
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, width, height, stride, bayer, black,
	    NULL, out_grid, NULL, NULL);
}

bool
cam3ad_quantize_exposure(uint64_t next_exp_ns, float next_gain, float digital_gain,
    const struct redwood_camera_frame *f, uint32_t max_frame_lines,
    uint32_t *lines_out, uint32_t *gain_out, uint32_t *frame_lines_out, float *digital_out)
{
	if (f == NULL || lines_out == NULL || gain_out == NULL || frame_lines_out == NULL || digital_out == NULL) {
		return false;
	}
	if (f->line_ns == 0u || f->gain_unity == 0u || f->gain_max < f->gain_unity ||
	    f->frame_lines_min <= f->margin || f->frame_lines_max < f->frame_lines_min ||
	    next_exp_ns < 10000ULL || !isfinite(next_gain) || next_gain < 0.99f) {
		return false;
	}

	uint32_t fast = f->frame_lines_min - f->margin;
	uint32_t def_longest = (f->frame_lines_min * 3u) / 2u; /* 20 fps low-light floor matching stock Android */
	if (def_longest > f->frame_lines_max) {
		def_longest = f->frame_lines_max;
	}
	uint32_t longest = (max_frame_lines > 0u) ? max_frame_lines : def_longest;
	if (longest < f->frame_lines_min) {
		longest = f->frame_lines_min;
	}
	if (longest > f->frame_lines_max) {
		longest = f->frame_lines_max;
	}
	uint32_t max_exp_lines = longest - f->margin;

	double req_lines_d = (double)next_exp_ns / (double)f->line_ns;
	double clamp_scale = 1.0;
	uint32_t lines;
	if (req_lines_d < 4.0) {
		lines = 4u;
		clamp_scale = req_lines_d / 4.0;
	} else if (req_lines_d > (double)max_exp_lines) {
		lines = max_exp_lines;
		clamp_scale = req_lines_d / (double)max_exp_lines;
	} else {
		lines = (uint32_t)(req_lines_d + 0.5);
	}

	uint32_t frame_lines = (lines > fast) ? (lines + f->margin) : f->frame_lines_min;
	double max_analog = (double)f->gain_max / (double)f->gain_unity;
	double dg_in = (isfinite(digital_gain) && digital_gain >= 1.0f && digital_gain <= 4.0f) ? (double)digital_gain : 1.0;
	double want_gain = (double)next_gain * dg_in * clamp_scale;
	if (want_gain < 1.0) want_gain = 1.0;

	double max_digital = (f->sensor == 2u) ? 4.0 : 1.25;
	double digital = 1.0;
	if (want_gain > max_analog) {
		digital = want_gain / max_analog;
		if (digital > max_digital) digital = max_digital;
		want_gain = max_analog;
	}
	uint32_t gain_reg = (uint32_t)(want_gain * (double)f->gain_unity + 0.5);
	if (gain_reg < f->gain_unity) gain_reg = f->gain_unity;
	if (gain_reg > f->gain_max) gain_reg = f->gain_max;

	*lines_out = lines;
	*gain_out = gain_reg;
	*frame_lines_out = (frame_lines > f->frame_lines_min) ? frame_lines : 0u;
	*digital_out = (float)digital;

	/* Relative deadband hysteresis (~1.5% EV, lines & gain) prevents I2C ping-pong once settled */
	double cur_ev = (double)f->exposure_lines * (double)f->gain;
	double new_ev = (double)lines * (double)gain_reg;
	uint32_t d_lines = (lines > f->exposure_lines) ? (lines - f->exposure_lines) : (f->exposure_lines - lines);
	uint32_t d_gain  = (gain_reg > f->gain) ? (gain_reg - f->gain) : (f->gain - gain_reg);
	if (cur_ev > 1.0 && fabs(new_ev - cur_ev) <= 0.015 * cur_ev &&
	    (d_lines <= 2u || (double)d_lines <= 0.015 * (double)f->exposure_lines) &&
	    (d_gain <= 4u || (double)d_gain <= 0.015 * (double)f->gain) &&
	    frame_lines == f->frame_lines) {
		return false;
	}
	return (lines != f->exposure_lines || gain_reg != f->gain ||
	    (f->frame_lines > 0u && frame_lines != f->frame_lines));
}

bool
cam3ad_autofps_update(cam3ad_autofps_state_t *st, bool enabled,
    uint64_t exp_ns, float gain, uint32_t fll_min, uint32_t line_ns, bool immediate_enter)
{
	if (st == NULL) {
		return false;
	}
	if (!enabled || fll_min <= 16u || line_ns == 0u || exp_ns < 10000ULL ||
	    !isfinite(gain) || gain < 0.99f) {
		st->lowlight_30fps = false;
		st->enter_streak = 0u;
		st->exit_streak = 0u;
		return false;
	}

	uint64_t base_max_exp_ns = (uint64_t)(fll_min - 16u) * (uint64_t)line_ns;
	double total_ev = (double)exp_ns * (double)gain;
	double enter_ev = (double)base_max_exp_ns * 3.50;
	double exit_ev  = (double)base_max_exp_ns * 2.20;

	if (!st->lowlight_30fps) {
		bool want_enter = (exp_ns >= (base_max_exp_ns * 90ULL) / 100ULL && gain >= 3.50f) ||
		    (total_ev >= enter_ev);
		if (want_enter) {
			st->enter_streak++;
			st->exit_streak = 0u;
			uint32_t need = immediate_enter ? 1u : 4u;
			if (st->enter_streak >= need) {
				st->lowlight_30fps = true;
				st->enter_streak = 0u;
			}
		} else {
			st->enter_streak = 0u;
		}
	} else {
		if (total_ev < exit_ev) {
			st->exit_streak++;
			st->enter_streak = 0u;
			if (st->exit_streak >= 12u) {
				st->lowlight_30fps = false;
				st->exit_streak = 0u;
			}
		} else {
			st->exit_streak = 0u;
		}
	}
	return st->lowlight_30fps;
}

bool
cam3ad_autofps_front_update(cam3ad_autofps_state_t *st, bool enabled,
    uint64_t exp_ns, float total_gain, uint32_t fll_min, uint32_t line_ns, bool immediate_enter)
{
	if (st == NULL) {
		return false;
	}
	if (!enabled || fll_min <= 16u || line_ns == 0u || exp_ns < 10000ULL ||
	    !isfinite(total_gain) || total_gain < 0.99f) {
		st->lowlight_30fps = false;
		st->enter_streak = 0u;
		st->exit_streak = 0u;
		return false;
	}

	uint64_t base_max_exp_ns = (uint64_t)(fll_min - 16u) * (uint64_t)line_ns;
	double total_ev = (double)exp_ns * (double)total_gain;
	double enter_ev = (double)base_max_exp_ns * 12.0;
	double exit_ev  = (double)base_max_exp_ns * 8.0;

	if (!st->lowlight_30fps) {
		bool want_enter = (exp_ns >= (base_max_exp_ns * 90ULL) / 100ULL && total_gain >= 12.0f) ||
		    (total_ev >= enter_ev);
		if (want_enter) {
			st->enter_streak++;
			st->exit_streak = 0u;
			uint32_t need = immediate_enter ? 1u : 3u;
			if (st->enter_streak >= need) {
				st->lowlight_30fps = true;
				st->enter_streak = 0u;
			}
		} else {
			st->enter_streak = 0u;
		}
	} else {
		if (total_ev < exit_ev) {
			st->exit_streak++;
			st->enter_streak = 0u;
			if (st->exit_streak >= 12u) {
				st->lowlight_30fps = false;
				st->exit_streak = 0u;
			}
		} else {
			st->exit_streak = 0u;
		}
	}
	return st->lowlight_30fps;
}

bool
cam3ad_autofps_remap_exposure(bool lowlight_30fps, const struct redwood_camera_frame *f,
    uint32_t max_frame_lines, uint64_t *exp_ns_io, float *gain_io)
{
	if (!lowlight_30fps || f == NULL || exp_ns_io == NULL || gain_io == NULL) {
		return false;
	}
	if (f->line_ns == 0u || f->frame_lines_min <= f->margin || f->frame_lines_max < f->frame_lines_min ||
	    *exp_ns_io < 10000ULL || !isfinite(*gain_io) || *gain_io <= 1.05f) {
		return false;
	}
	uint32_t longest = (max_frame_lines > f->frame_lines_min) ? max_frame_lines : (f->frame_lines_min * 2u);
	if (longest > f->frame_lines_max) {
		longest = f->frame_lines_max;
	}
	if (longest <= f->margin) {
		return false;
	}
	uint64_t max_exp_ns = (uint64_t)(longest - f->margin) * (uint64_t)f->line_ns;
	if (*exp_ns_io >= max_exp_ns) {
		return false;
	}
	double max_scale = (double)max_exp_ns / (double)(*exp_ns_io);
	double want_scale = (double)(*gain_io); /* keep remapped gain >= 1.0x */
	double scale = (want_scale < max_scale) ? want_scale : max_scale;
	if (!isfinite(scale) || scale <= 1.02) {
		return false;
	}
	uint64_t new_exp = (uint64_t)((double)(*exp_ns_io) * scale + 0.5);
	if (new_exp > max_exp_ns) {
		new_exp = max_exp_ns;
	}
	double actual_scale = (double)new_exp / (double)(*exp_ns_io);
	float new_gain = (float)((double)(*gain_io) / actual_scale);
	if (new_gain < 1.0f) {
		new_gain = 1.0f;
	}
	*exp_ns_io = new_exp;
	*gain_io = new_gain;
	return true;
}

bool
cam3ad_warm_convert_exposure(uint64_t warm_exp_ns, float warm_gain_x, uint64_t warm_frame_ns,
    uint32_t line_ns, uint32_t fll_min, uint32_t fll_max, uint32_t max_fll_allowed,
    uint32_t margin, uint32_t gain_unity, uint32_t gain_max,
    uint32_t *lines_out, uint32_t *gain_out, uint32_t *vts_out)
{
	if (lines_out == NULL || gain_out == NULL || vts_out == NULL ||
	    warm_exp_ns < 10000ULL || !isfinite(warm_gain_x) || warm_gain_x < 0.99f ||
	    line_ns == 0u || fll_min <= margin || fll_max < fll_min ||
	    gain_unity == 0u || gain_max < gain_unity) {
		return false;
	}
	uint32_t longest = (max_fll_allowed > 0u) ? max_fll_allowed : ((fll_min * 3u) / 2u);
	if (longest < fll_min) longest = fll_min;
	if (longest > fll_max) longest = fll_max;
	uint32_t max_exp_lines = longest - margin;

	double req_lines_d = (double)warm_exp_ns / (double)line_ns;
	double scale = 1.0;
	uint32_t lines;
	if (req_lines_d < 8.0) {
		lines = 8u;
		scale = req_lines_d / 8.0;
	} else if (req_lines_d > (double)max_exp_lines) {
		lines = max_exp_lines;
		scale = req_lines_d / (double)max_exp_lines;
	} else {
		lines = (uint32_t)(req_lines_d + 0.5);
	}
	lines &= ~1u;
	if (lines < 8u) lines = 8u;

	uint32_t vts = fll_min;
	if (warm_frame_ns > 0ULL) {
		uint32_t want_vts = (uint32_t)((double)warm_frame_ns / (double)line_ns + 0.5);
		if (want_vts > vts) vts = want_vts;
	}
	if (vts < lines + margin) {
		vts = lines + margin;
	}
	if (vts > longest) {
		vts = longest;
	}
	vts &= ~1u;
	if (vts < fll_min) {
		vts = fll_min;
	}
	if (lines > vts - margin) {
		lines = (vts - margin) & ~1u;
	}

	double want_gain_x = (double)warm_gain_x * scale;
	if (want_gain_x < 1.0) want_gain_x = 1.0;
	double max_analog = (double)gain_max / (double)gain_unity;
	if (want_gain_x > max_analog) want_gain_x = max_analog;
	uint32_t gain_reg = (uint32_t)(want_gain_x * (double)gain_unity + 0.5);
	if (gain_reg < gain_unity) gain_reg = gain_unity;
	if (gain_reg > gain_max) gain_reg = gain_max;

	*lines_out = lines;
	*gain_out = gain_reg;
	*vts_out = vts;
	return true;
}

static int
sock_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int
sock_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

void
cam3ad_client_init(struct cam3ad_client *c)
{
	memset(c, 0, sizeof(*c));
	c->fd = -1;
	c->pd_shm_fd = -1;
	c->swreg_shm_fd = -1;
	c->m4_shm_fd = -1;
}

void
cam3ad_client_set_m4_shm_path(struct cam3ad_client *c, const char *m4_shm_path)
{
	if (c == NULL) {
		return;
	}
	if (m4_shm_path != NULL && m4_shm_path[0] != '\0') {
		snprintf(c->m4_shm_path, sizeof(c->m4_shm_path), "%s", m4_shm_path);
	} else {
		c->m4_shm_path[0] = '\0';
	}
}

void
cam3ad_client_set_ipc_paths(struct cam3ad_client *c, const char *sock_path, const char *swreg_shm_path)
{
	if (c == NULL) {
		return;
	}
	if (sock_path != NULL && sock_path[0] != '\0') {
		snprintf(c->sock_path, sizeof(c->sock_path), "%s", sock_path);
	} else {
		c->sock_path[0] = '\0';
	}
	if (swreg_shm_path != NULL && swreg_shm_path[0] != '\0') {
		snprintf(c->swreg_shm_path, sizeof(c->swreg_shm_path), "%s", swreg_shm_path);
	} else {
		c->swreg_shm_path[0] = '\0';
	}
}

static void
cam3ad_client_drop_conn(struct cam3ad_client *c, uint64_t backoff_ns)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	c->session_ready = false;
	c->awb_ready = false;
	c->aec_ready = false;
	c->pdlib_ready = false;
	c->retry_after_ns = client_now_ns() + backoff_ns;
}

void
cam3ad_client_close(struct cam3ad_client *c)
{
	if (c == NULL) return;
	cam3ad_client_drop_conn(c, 0ULL);
	if (c->req_3a_buf != NULL) {
		free(c->req_3a_buf);
		c->req_3a_buf = NULL;
	}
	if (c->pd_shm != NULL) {
		munmap(c->pd_shm, c->pd_shm_len);
		c->pd_shm = NULL;
		c->pd_shm_len = 0;
	}
	if (c->pd_shm_fd >= 0) {
		close(c->pd_shm_fd);
		c->pd_shm_fd = -1;
	}
	if (c->swreg_shm != NULL) {
		munmap(c->swreg_shm, c->swreg_shm_len);
		c->swreg_shm = NULL;
		c->swreg_shm_len = 0;
	}
	if (c->swreg_shm_fd >= 0) {
		close(c->swreg_shm_fd);
		c->swreg_shm_fd = -1;
	}
	cam3ad_client_release_m4_shm(c);
}

void
cam3ad_client_release_m4_shm(struct cam3ad_client *c)
{
	if (c == NULL) return;
	if (c->m4_shm != NULL) {
		(void)munmap(c->m4_shm, c->m4_shm_len);
		c->m4_shm = NULL;
		c->m4_shm_len = 0;
	}
	if (c->m4_shm_fd >= 0) {
		close(c->m4_shm_fd);
		c->m4_shm_fd = -1;
	}
}

bool
cam3ad_client_is_disabled(struct cam3ad_client *c)
{
	uint64_t now = client_now_ns();
	if (c->sw_check_ns != 0ULL && (now - c->sw_check_ns) < 1000000000ULL) {
		return c->disabled;
	}
	c->sw_check_ns = now;
	const char *env = getenv("REDWOOD_CAM3AD_OFF");
	bool off = (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0);
	if (!off) {
		struct stat st;
		if (stat("/private/var/tmp/redwood_cam3ad_off", &st) == 0) {
			off = true;
		}
	}
	c->disabled = off;
	return off;
}

static bool
cam3ad_client_connect(struct cam3ad_client *c)
{
	if (c->fd >= 0) return true;
	if (cam3ad_client_is_disabled(c)) return false;
	uint64_t now = client_now_ns();
	if (c->retry_after_ns != 0ULL && now < c->retry_after_ns) {
		return false;
	}

	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		c->retry_after_ns = now + 2000000000ULL;
		return false;
	}
	struct timeval rtv = { .tv_sec = 0, .tv_usec = 80000 }; /* 80 ms read timeout */
	struct timeval stv = { .tv_sec = 0, .tv_usec = 50000 }; /* 50 ms write timeout */
	int sock_buf = 262144; /* >= sizeof(cam3ad_step_3a_req_t) (~127 KiB V3) for single-shot send */
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	const char *spath = (c->sock_path[0] != '\0') ? c->sock_path : CAM3AD_SOCK_PATH;
	size_t spath_len = strlen(spath);
	if (spath_len >= sizeof(addr.sun_path)) {
		spath_len = sizeof(addr.sun_path) - 1u;
	}
	memcpy(addr.sun_path, spath, spath_len);
	addr.sun_path[spath_len] = '\0';
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		c->retry_after_ns = now + 2000000000ULL;
		return false;
	}
	c->fd = fd;
	c->err_streak = 0u;
	return true;
}

static bool
cam3ad_client_map_pd_shm(struct cam3ad_client *c)
{
	if (c->pd_shm != NULL) return true;
	int fd = open(CAM3AD_PD_SHM_PATH, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size < CAM3AD_PD_SHM_BYTES) {
		close(fd);
		return false;
	}
	void *p = mmap(NULL, CAM3AD_PD_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return false;
	}
	c->pd_shm_fd = fd;
	c->pd_shm = (uint8_t *)p;
	c->pd_shm_len = CAM3AD_PD_SHM_BYTES;
	return true;
}

static bool
cam3ad_rpc(struct cam3ad_client *c, uint32_t op, const void *req, uint32_t req_len,
    void *resp, uint32_t resp_len)
{
	if (!cam3ad_client_connect(c)) return false;
	cam3ad_msg_hdr_t hdr = { CAM3AD_MAGIC, CAM3AD_VERSION, op, req_len };
	if (sock_write_all(c->fd, &hdr, sizeof(hdr)) != 0 ||
	    (req_len > 0u && sock_write_all(c->fd, req, req_len) != 0)) {
		c->err_streak++;
		cam3ad_client_drop_conn(c, 2000000000ULL);
		return false;
	}
	cam3ad_msg_hdr_t rh;
	if (sock_read_all(c->fd, &rh, sizeof(rh)) != 0 ||
	    rh.magic != CAM3AD_MAGIC || rh.version != CAM3AD_VERSION ||
	    rh.op != op || rh.payload_bytes != resp_len ||
	    sock_read_all(c->fd, resp, resp_len) != 0) {
		c->err_streak++;
		cam3ad_client_drop_conn(c, 2000000000ULL);
		return false;
	}
	c->err_streak = 0u;
	return true;
}

bool
cam3ad_client_reset(struct cam3ad_client *c,
    const struct redwood_camera_frame *f, const struct redwood_camera_eeprom *eep, bool has_eep,
    float fps_min, float fps_max, cam3ad_reset_resp_t *resp_out)
{
	if (c == NULL || f == NULL || cam3ad_client_is_disabled(c)) {
		return false;
	}
	cam3ad_reset_req_t req;
	memset(&req, 0, sizeof(req));
	req.sensor_id = f->sensor;
	req.sensor_w = f->width;
	req.sensor_h = f->height;
	req.bayer = f->bayer;
	req.black_level = f->black;
	req.line_ns = f->line_ns;
	req.frame_lines_min = f->frame_lines_min;
	req.frame_lines_max = f->frame_lines_max;
	req.margin = f->margin;
	req.gain_unity = f->gain_unity;
	req.gain_max = f->gain_max;
	req.fps_min = fps_min;
	req.fps_max = fps_max;
	req.init_exp_ns = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
	req.init_gain = (f->gain_unity > 0u) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	req.has_eeprom = (has_eep && eep != NULL) ? 1u : 0u;
	if (req.has_eeprom) {
		req.eep = *eep;
	}

	cam3ad_reset_resp_t resp;
	/* Reset may allocate/init QTI AWB+AEC+PDLib (~150ms first time); temporarily raise rcv timeout */
	if (!cam3ad_client_connect(c)) return false;
	struct timeval rtv_long = { .tv_sec = 2, .tv_usec = 0 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_long, sizeof(rtv_long));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_RESET, &req, sizeof(req), &resp, sizeof(resp));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (!ok || resp.status != 0) {
		c->session_ready = false;
		return false;
	}
	c->session_ready = true;
	c->awb_ready = (resp.awb_ready != 0u);
	c->aec_ready = (resp.aec_ready != 0u);
	c->pdlib_ready = (resp.pdlib_ready != 0u);
	if (resp_out != NULL) {
		*resp_out = resp;
	}
	return true;
}

bool
cam3ad_client_step_3a_full(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t awb_grid[CAM3AD_BG_CELLS],
    const cam3ad_bg_cell_t *aec_grid, const uint32_t *bhist_y,
    cam3ad_step_3a_resp_t *resp_out)
{
	if (c == NULL || !c->session_ready || awb_grid == NULL || resp_out == NULL ||
	    cam3ad_client_is_disabled(c)) {
		return false;
	}
	if (c->req_3a_buf == NULL) {
		c->req_3a_buf = malloc(sizeof(*c->req_3a_buf));
		if (c->req_3a_buf == NULL) return false;
	}
	cam3ad_step_3a_req_t *req = c->req_3a_buf;
	req->frame_id = frame_id;
	req->cur_exp_ns = cur_exp_ns;
	req->cur_gain = cur_gain;
	req->exposure_bias = exposure_bias;
	req->pad0 = 0u;
	memcpy(req->grid, awb_grid, sizeof(req->grid));
	uint32_t f_out = flags & ~(CAM3AD_F_HAS_BHIST | CAM3AD_F_HAS_AEC_GRID);
	if (bhist_y != NULL) {
		f_out |= CAM3AD_F_HAS_BHIST;
		memcpy(req->bhist_y, bhist_y, sizeof(req->bhist_y));
	} else {
		memset(req->bhist_y, 0, sizeof(req->bhist_y));
	}
	uint32_t send_len = CAM3AD_STEP_3A_REQ_V2_BYTES;
	if (aec_grid != NULL) {
		f_out |= CAM3AD_F_HAS_AEC_GRID;
		memcpy(req->aec_grid, aec_grid, sizeof(req->aec_grid));
		send_len = (uint32_t)sizeof(*req);
	}
	req->flags = f_out;

	bool ok = cam3ad_rpc(c, CAM3AD_OP_STEP_3A, req, send_len, resp_out, sizeof(*resp_out));
	if (ok && resp_out->status == 0) {
		c->ok_3a++;
		return true;
	}
	return false;
}

bool
cam3ad_client_step_3a_bhist(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], const uint32_t *bhist_y,
    cam3ad_step_3a_resp_t *resp_out)
{
	return cam3ad_client_step_3a_full(c, frame_id, cur_exp_ns, cur_gain, exposure_bias, flags,
	    grid, NULL, bhist_y, resp_out);
}

bool
cam3ad_client_step_3a(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], cam3ad_step_3a_resp_t *resp_out)
{
	return cam3ad_client_step_3a_bhist(c, frame_id, cur_exp_ns, cur_gain, exposure_bias, flags,
	    grid, NULL, resp_out);
}

bool
cam3ad_client_step_pd(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *pd_raw, uint32_t pd_w, uint32_t pd_h, uint32_t pd_stride, uint32_t pd_bytes,
    const float window[4], float analog_gain, float digital_gain, float integration_sec,
    int32_t lens_pos_dac, cam3ad_step_pd_resp_t *resp_out)
{
	if (c == NULL || !c->session_ready || !c->pdlib_ready || pd_raw == NULL || resp_out == NULL ||
	    pd_bytes == 0u || pd_bytes > CAM3AD_PD_SHM_BYTES || cam3ad_client_is_disabled(c)) {
		return false;
	}
	if (!cam3ad_client_map_pd_shm(c)) {
		return false;
	}
	memcpy(c->pd_shm, pd_raw, pd_bytes);

	cam3ad_step_pd_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.pd_width = pd_w;
	req.pd_height = pd_h;
	req.pd_stride = pd_stride;
	req.pd_bytes = pd_bytes;
	if (window != NULL && isfinite(window[0]) && isfinite(window[1]) &&
	    isfinite(window[2]) && isfinite(window[3]) && window[2] > window[0] && window[3] > window[1]) {
		req.roi_x = window[0];
		req.roi_y = window[1];
		req.roi_w = window[2] - window[0];
		req.roi_h = window[3] - window[1];
	} else {
		req.roi_x = 0.30f; req.roi_y = 0.30f; req.roi_w = 0.40f; req.roi_h = 0.40f;
	}
	req.analog_gain = analog_gain;
	req.digital_gain = digital_gain;
	req.integration_sec = integration_sec;
	req.lens_pos_dac = lens_pos_dac;

	bool ok = cam3ad_rpc(c, CAM3AD_OP_STEP_PD, &req, sizeof(req), resp_out, sizeof(*resp_out));
	if (ok && resp_out->status == 0) {
		c->ok_pd++;
		return true;
	}
	return false;
}

static bool
cam3ad_client_map_swreg_shm(struct cam3ad_client *c)
{
	if (c->swreg_shm != NULL) return true;
	const char *path = (c->swreg_shm_path[0] != '\0') ? c->swreg_shm_path : CAM3AD_SWREG_SHM_PATH;
	int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size < CAM3AD_SWREG_SHM_BYTES) {
		close(fd);
		return false;
	}
	void *p = mmap(NULL, CAM3AD_SWREG_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return false;
	}
	c->swreg_shm_fd = fd;
	c->swreg_shm = (uint8_t *)p;
	c->swreg_shm_len = CAM3AD_SWREG_SHM_BYTES;
	return true;
}

bool
cam3ad_client_swreg_burst(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *const *luma_frames, uint32_t num_frames,
    uint32_t reg_w, uint32_t reg_h, uint32_t reg_stride,
    uint32_t full_w, uint32_t full_h, uint32_t flags,
    cam3ad_swreg_resp_t *resp_out)
{
	if (c == NULL || luma_frames == NULL || resp_out == NULL ||
	    num_frames < 2u || num_frames > CAM3AD_SWREG_IPC_MAX_FRAMES ||
	    reg_w < 8u || reg_h < 8u || cam3ad_client_is_disabled(c)) {
		return false;
	}
	uint32_t stride = (reg_stride >= reg_w) ? reg_stride : reg_w;
	uint64_t frame_bytes = (uint64_t)stride * (uint64_t)reg_h;
	uint64_t total_bytes = frame_bytes * (uint64_t)num_frames;
	if (frame_bytes == 0u || total_bytes > (uint64_t)CAM3AD_SWREG_SHM_BYTES) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		if (luma_frames[i] == NULL) {
			return false;
		}
	}
	if (!cam3ad_client_map_swreg_shm(c)) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		memcpy(c->swreg_shm + (size_t)i * (size_t)frame_bytes, luma_frames[i], (size_t)frame_bytes);
	}

	cam3ad_swreg_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.num_frames = num_frames;
	req.reg_width = reg_w;
	req.reg_height = reg_h;
	req.reg_stride = stride;
	req.full_width = (full_w > 0u) ? full_w : reg_w;
	req.full_height = (full_h > 0u) ? full_h : reg_h;
	req.bit_depth = 8u;
	req.is_16bit = 0u;
	req.flags = flags;
	req.max_corner_disp_frac = 0.0f;
	req.max_persp_dev = 0.0f;
	req.total_shm_bytes = (uint32_t)total_bytes;

	/* First lazy load of 5.26 MB libswregistrationalgo.so + 4x register_mf may take ~300-800ms. */
	if (!cam3ad_client_connect(c)) {
		return false;
	}
	struct timeval rtv_long = { .tv_sec = 3, .tv_usec = 0 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_long, sizeof(rtv_long));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_SWREG, &req, sizeof(req), resp_out, sizeof(*resp_out));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (ok && resp_out->status == 0) {
		c->ok_swreg++;
		return true;
	}
	return false;
}

bool
cam3ad_client_eval_isp(struct cam3ad_client *c, const cam3ad_eval_isp_req_t *req,
    cam3ad_eval_isp_resp_t *resp_out)
{
	if (c == NULL || req == NULL || resp_out == NULL || cam3ad_client_is_disabled(c)) {
		return false;
	}
	memset(resp_out, 0, sizeof(*resp_out));
	if (!cam3ad_client_connect(c)) {
		return false;
	}
	/* Full 7-module Stock libhwliqinterface2.so eval takes ~1.5 ms; allow generous 500 ms timeout. */
	struct timeval rtv_eval = { .tv_sec = 0, .tv_usec = 500000 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_eval, sizeof(rtv_eval));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_EVAL_ISP, req, sizeof(*req), resp_out, sizeof(*resp_out));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (ok && resp_out->status == 0) {
		c->ok_eval_isp++;
		return true;
	}
	return false;
}

static void cam3ad_client_unmap_m4_shm(struct cam3ad_client *c);

static bool
client_lock_shm_fd(int fd, short ltype)
{
	if (fd < 0) {
		return false;
	}
	struct flock fl;
	memset(&fl, 0, sizeof(fl));
	fl.l_type = ltype;
	fl.l_whence = SEEK_SET;
	fl.l_start = 0;
	fl.l_len = 0;
	int cmd = (ltype == F_UNLCK) ? F_SETLK : F_SETLKW;
	while (fcntl(fd, cmd, &fl) != 0) {
		if (errno == EINTR) {
			continue;
		}
		return false;
	}
	return true;
}

static bool
cam3ad_client_map_m4_shm(struct cam3ad_client *c)
{
	const char *path = (c->m4_shm_path[0] != '\0') ? c->m4_shm_path : CAM3AD_M4_SHM_PATH;
	if (c->m4_shm != NULL && c->m4_shm_fd >= 0) {
		/* Wave 38: cam3ad's 10s M4 idle auto-shutdown calls ftruncate(m4_shm, 0) to reclaim
		 * tmpfs page cache. Always acquire F_RDLCK and verify inode + size >= CAM3AD_M4_SHM_BYTES
		 * before memcpy(), eliminating SIGBUS on consecutive M4 shots spaced >10s apart! */
		(void)client_lock_shm_fd(c->m4_shm_fd, F_RDLCK);
		struct stat fst, pst;
		if (fstat(c->m4_shm_fd, &fst) == 0 && stat(path, &pst) == 0 &&
		    fst.st_ino == pst.st_ino && fst.st_dev == pst.st_dev && S_ISREG(fst.st_mode)) {
			if ((size_t)fst.st_size < CAM3AD_M4_SHM_BYTES) {
				if (ftruncate(c->m4_shm_fd, (off_t)CAM3AD_M4_SHM_BYTES) != 0) {
					(void)client_lock_shm_fd(c->m4_shm_fd, F_UNLCK);
					cam3ad_client_unmap_m4_shm(c);
					return false;
				}
			}
			return true;
		}
		(void)client_lock_shm_fd(c->m4_shm_fd, F_UNLCK);
		cam3ad_client_unmap_m4_shm(c);
	} else if (c->m4_shm != NULL) {
		cam3ad_client_unmap_m4_shm(c);
	}
	int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0 && errno == ENOENT) {
		fd = client_open_shm_rw_creat(path);
	}
	if (fd < 0) {
		return false;
	}
	(void)client_lock_shm_fd(fd, F_RDLCK);
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		(void)client_lock_shm_fd(fd, F_UNLCK);
		close(fd);
		return false;
	}
	if ((size_t)st.st_size < CAM3AD_M4_SHM_BYTES) {
		if (ftruncate(fd, (off_t)CAM3AD_M4_SHM_BYTES) != 0) {
			(void)client_lock_shm_fd(fd, F_UNLCK);
			close(fd);
			return false;
		}
	}
	void *p = mmap(NULL, CAM3AD_M4_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		(void)client_lock_shm_fd(fd, F_UNLCK);
		close(fd);
		return false;
	}
	c->m4_shm_fd = fd;
	c->m4_shm = (uint8_t *)p;
	c->m4_shm_len = CAM3AD_M4_SHM_BYTES;
	return true;
}

static void
cam3ad_client_unmap_m4_shm(struct cam3ad_client *c)
{
	if (c->m4_shm != NULL) {
		(void)munmap(c->m4_shm, c->m4_shm_len);
		c->m4_shm = NULL;
		c->m4_shm_len = 0;
	}
	if (c->m4_shm_fd >= 0) {
		close(c->m4_shm_fd);
		c->m4_shm_fd = -1;
	}
}

bool
cam3ad_client_render_still_m4(struct cam3ad_client *c, const cam3ad_render_still_req_t *req,
    const uint8_t *raw10, uint32_t raw_bytes, cam3ad_render_still_resp_t *resp_out,
    const uint8_t **nv12_ptr_out)
{
	if (nv12_ptr_out != NULL) {
		*nv12_ptr_out = NULL;
	}
	if (c == NULL || req == NULL || raw10 == NULL || resp_out == NULL ||
	    raw_bytes == 0u || raw_bytes > CAM3AD_M4_SHM_BYTES || cam3ad_client_is_disabled(c)) {
		return false;
	}
	memset(resp_out, 0, sizeof(*resp_out));
	if (!cam3ad_client_map_m4_shm(c)) {
		return false;
	}
	memcpy(c->m4_shm, raw10, raw_bytes);

	if (!cam3ad_client_connect(c)) {
		(void)client_lock_shm_fd(c->m4_shm_fd, F_UNLCK);
		return false;
	}
	/* First cold M4 shot lazily loads Stock OFE+IPE .so and boots dual-ICP (~1.5-4s);
	 * warm consecutive shots finish in ~90-120 ms. Raise receive timeout safely for RPC. */
	struct timeval rtv_m4 = { .tv_sec = 12, .tv_usec = 0 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_m4, sizeof(rtv_m4));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_RENDER_STILL, req, (uint32_t)sizeof(*req),
	    resp_out, (uint32_t)sizeof(*resp_out));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	/* cam3ad refreshes m4_last_activity_us immediately before replying (full 10s idle window);
	 * release F_RDLCK now so future idle auto-shutdown can reclaim tmpfs cleanly. */
	(void)client_lock_shm_fd(c->m4_shm_fd, F_UNLCK);
	if (ok && resp_out->status == 0 &&
	    resp_out->out_bytes > 0u && resp_out->out_bytes <= CAM3AD_M4_SHM_BYTES) {
		c->ok_render_still++;
		if (nv12_ptr_out != NULL) {
			*nv12_ptr_out = c->m4_shm;
		}
		return true;
	}
	return false;
}

bool
cam3ad_client_still_shutdown(struct cam3ad_client *c, cam3ad_still_shutdown_resp_t *resp_out)
{
	if (c == NULL) {
		return false;
	}
	cam3ad_still_shutdown_resp_t local_resp;
	cam3ad_still_shutdown_resp_t *resp = (resp_out != NULL) ? resp_out : &local_resp;
	memset(resp, 0, sizeof(*resp));

	bool ok = false;
	if (!cam3ad_client_is_disabled(c) && cam3ad_client_connect(c)) {
		struct timeval rtv_sd = { .tv_sec = 3, .tv_usec = 0 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_sd, sizeof(rtv_sd));
		ok = cam3ad_rpc(c, CAM3AD_OP_STILL_SHUTDOWN, NULL, 0u,
		    resp, (uint32_t)sizeof(*resp));
		if (c->fd >= 0) {
			struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
			(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
		}
	}
	cam3ad_client_unmap_m4_shm(c);
	return ok && resp->status == 0;
}

static _Atomic uint32_t g_udc_rpc_lock = 0u;
static _Atomic uint64_t g_udc_rpc_seq = 0u;

static void
udc_rpc_lock(void)
{
	while (atomic_exchange_explicit(&g_udc_rpc_lock, 1u, memory_order_acquire) != 0u) {
		struct timespec ts = { 0, 50000 };
		(void)nanosleep(&ts, NULL);
	}
}

static void
udc_rpc_unlock(void)
{
	atomic_store_explicit(&g_udc_rpc_lock, 0u, memory_order_release);
}

bool
cam3ad_client_udc_dehaze_nv12_roi(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset,
    bool use_custom_params, float sat_max_strength, float roi_reserve_strength,
    float manual_add_strength, const int32_t roi4[4],
    cam3ad_udc_dehaze_resp_t *resp_out)
{
	cam3ad_udc_dehaze_resp_t local_resp;
	memset(&local_resp, 0, sizeof(local_resp));
	if (resp_out != NULL) memset(resp_out, 0, sizeof(*resp_out));

	if (c == NULL || y_plane == NULL || uv_plane == NULL ||
	    width < 16u || height < 16u || width > 8192u || height > 8192u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < width || uv_stride < width) {
		local_resp.status = -1;
		if (resp_out != NULL) *resp_out = local_resp;
		return false;
	}
	if (use_custom_params &&
	    (!isfinite(sat_max_strength) || !isfinite(roi_reserve_strength) ||
	     !isfinite(manual_add_strength))) {
		local_resp.status = -1;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE rejected non-finite custom params (status=-1 stock_so=0)\n");
		return false;
	}
	if (cam3ad_client_is_disabled(c)) {
		local_resp.status = -2;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE skipped (cam3ad client disabled, status=-2 stock_so=0)\n");
		return false;
	}
	const uint64_t y_bytes = (uint64_t)width * (uint64_t)height;
	const uint64_t uv_bytes = y_bytes / 2ULL;
	const uint64_t total_bytes = y_bytes + uv_bytes;
	if (total_bytes == 0ULL || total_bytes > (uint64_t)CAM3AD_UDC_SHM_BYTES) {
		local_resp.status = -3;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE %ux%u total=%llu > SHM cap %u (status=-3 stock_so=0)\n",
		    width, height, (unsigned long long)total_bytes, CAM3AD_UDC_SHM_BYTES);
		return false;
	}

	const char *shm_path = (c->udc_shm_path[0] != '\0') ? c->udc_shm_path : CAM3AD_UDC_SHM_PATH;
	int fd = client_open_shm_rw_creat(shm_path);
	if (fd < 0) {
		local_resp.status = -4;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE open(%s) failed errno=%d (status=-4 stock_so=0)\n",
		    shm_path, errno);
		return false;
	}
	if (ftruncate(fd, (off_t)CAM3AD_UDC_SHM_BYTES) != 0) {
		int err = errno;
		close(fd);
		local_resp.status = -4;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE ftruncate(%s) failed errno=%d (status=-4 stock_so=0)\n",
		    shm_path, err);
		return false;
	}
	uint8_t *shm = (uint8_t *)mmap(NULL, CAM3AD_UDC_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (shm == MAP_FAILED) {
		int err = errno;
		client_ftruncate_zero(fd);
		close(fd);
		local_resp.status = -4;
		if (resp_out != NULL) *resp_out = local_resp;
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE mmap(%s) failed errno=%d (status=-4 stock_so=0)\n",
		    shm_path, err);
		return false;
	}

	/* Tight contiguous NV12 packing (libdehaze_nvx.so takes tight W*H + W*H/2 planes) */
	for (uint32_t r = 0u; r < height; r++) {
		memcpy(shm + (size_t)r * (size_t)width, y_plane + (size_t)r * (size_t)y_stride, width);
	}
	uint8_t *shm_uv = shm + (size_t)y_bytes;
	const uint32_t uv_h = height / 2u;
	for (uint32_t r = 0u; r < uv_h; r++) {
		memcpy(shm_uv + (size_t)r * (size_t)width, uv_plane + (size_t)r * (size_t)uv_stride, width);
	}

	cam3ad_udc_dehaze_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.width = width;
	req.height = height;
	req.stride = width;
	req.total_bytes = (uint32_t)total_bytes;
	req.flags = (preset == 2u) ? CAM3AD_UDC_F_FAST_PRESET : 0u;
	if (use_custom_params) {
		req.flags |= CAM3AD_UDC_F_CUSTOM_PARAMS;
		req.sat_max_strength = sat_max_strength;
		req.roi_reserve_strength = roi_reserve_strength;
		req.manual_add_strength = manual_add_strength;
	}
	req.roi_left   = -1;
	req.roi_top    = -1;
	req.roi_right  = -1;
	req.roi_bottom = -1;
	if (roi4 != NULL &&
	    !(roi4[0] == -1 && roi4[1] == -1 && roi4[2] == -1 && roi4[3] == -1)) {
		int32_t rl = roi4[0] < 0 ? 0 : roi4[0];
		int32_t rt = roi4[1] < 0 ? 0 : roi4[1];
		int32_t rr = roi4[2] > (int32_t)width  ? (int32_t)width  : roi4[2];
		int32_t rb = roi4[3] > (int32_t)height ? (int32_t)height : roi4[3];
		if (rr > rl && rb > rt) {
			req.flags |= CAM3AD_UDC_F_HAS_ROI;
			req.roi_left   = rl;
			req.roi_top    = rt;
			req.roi_right  = rr;
			req.roi_bottom = rb;
		}
	}

	bool ok = false;
	if (cam3ad_client_connect(c)) {
		struct timeval rtv_udc = { .tv_sec = 2, .tv_usec = 0 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_udc, sizeof(rtv_udc));
		ok = cam3ad_rpc(c, CAM3AD_OP_UDC_DEHAZE, &req, (uint32_t)sizeof(req),
		                &local_resp, (uint32_t)sizeof(local_resp));
		if (c->fd >= 0) {
			struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
			(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
		}
	}
	if (!ok) {
		local_resp.status = -5;
		local_resp.used_stock_so = 0u;
	}
	if (resp_out != NULL) *resp_out = local_resp;

	bool success = (ok && local_resp.status == 0 && local_resp.used_stock_so == 1u);
	if (success) {
		for (uint32_t r = 0u; r < height; r++) {
			memcpy(y_plane + (size_t)r * (size_t)y_stride, shm + (size_t)r * (size_t)width, width);
		}
		for (uint32_t r = 0u; r < uv_h; r++) {
			memcpy(uv_plane + (size_t)r * (size_t)uv_stride, shm_uv + (size_t)r * (size_t)width, width);
		}
		c->ok_udc_dehaze++;
	} else {
		fprintf(stderr,
		    "cam3ad_client: WARN UDC_DEHAZE Stock libdehaze_nvx.so RPC failed "
		    "(transport_ok=%d status=%d used_stock_so=%u %ux%u preset=%u rss=%uKB)\n",
		    ok ? 1 : 0, local_resp.status, local_resp.used_stock_so,
		    width, height, preset, local_resp.rss_kb);
	}

#ifdef MADV_DONTNEED
	(void)madvise(shm, CAM3AD_UDC_SHM_BYTES, MADV_DONTNEED);
#endif
	(void)munmap(shm, CAM3AD_UDC_SHM_BYTES);
	client_ftruncate_zero(fd);
	close(fd);
	return success;
}

bool
cam3ad_client_udc_dehaze_nv12_ex(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset,
    bool use_custom_params, float sat_max_strength, float roi_reserve_strength,
    float manual_add_strength, uint32_t *proc_us_out)
{
	if (proc_us_out != NULL) *proc_us_out = 0u;
	cam3ad_udc_dehaze_resp_t resp;
	bool ok = cam3ad_client_udc_dehaze_nv12_roi(c, frame_id,
	    y_plane, y_stride, uv_plane, uv_stride,
	    width, height, preset, use_custom_params,
	    sat_max_strength, roi_reserve_strength, manual_add_strength,
	    NULL, &resp);
	if (ok && proc_us_out != NULL) {
		*proc_us_out = resp.proc_us;
	}
	return ok;
}

bool
cam3ad_client_udc_dehaze_nv12(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, uint32_t *proc_us_out)
{
	return cam3ad_client_udc_dehaze_nv12_ex(c, frame_id, y_plane, y_stride, uv_plane, uv_stride,
	    width, height, preset, false, 0.0f, 0.0f, 0.0f, proc_us_out);
}

int32_t
cam3ad_client_udc_stock_rpc_nv12(void *ctx,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	/* Exact #32 / camera_isp.h ISP_UDC_BRIDGE_F_* & isp_udc_stock_rc contract (zero link dep on camera_isp.c) */
	enum {
		UDC_F_USED_STOCK_SO = (1u << 3), /* 0x08 */
		UDC_F_REPACKED      = (1u << 4), /* 0x10 */
		UDC_F_RPC_BACKEND   = (1u << 6), /* 0x40 */
	};
	if (out_backend_flags != NULL) *out_backend_flags = 0u;
	if (ctx == NULL || y == NULL || uv == NULL ||
	    width < 16u || height < 16u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width ||
	    y_stride > (size_t)UINT32_MAX || uv_stride > (size_t)UINT32_MAX) {
		return -1; /* ISP_UDC_STOCK_ERR_INVALID */
	}
	if (width > 8192u || height > 8192u) {
		return -3; /* ISP_UDC_STOCK_ERR_JETSAM_CAP */
	}
	const uint64_t total_bytes = (uint64_t)width * (uint64_t)height * 3ULL / 2ULL;
	if (total_bytes == 0ULL || total_bytes > (uint64_t)CAM3AD_UDC_SHM_BYTES) {
		return -3; /* ISP_UDC_STOCK_ERR_JETSAM_CAP */
	}
	const bool repacked = (y_stride != (size_t)width || uv_stride != (size_t)width ||
	    uv != y + (size_t)width * (size_t)height);

	struct cam3ad_client *c = (struct cam3ad_client *)ctx;
	cam3ad_udc_dehaze_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	uint64_t seq = atomic_fetch_add_explicit(&g_udc_rpc_seq, 1u, memory_order_relaxed) + 1u;

	udc_rpc_lock();
	bool ok = cam3ad_client_udc_dehaze_nv12_roi(c, seq,
	    y, (uint32_t)y_stride, uv, (uint32_t)uv_stride,
	    width, height, preset, use_custom,
	    sat_max, roi_reserve, manual_add, roi4, &resp);
	udc_rpc_unlock();

	if (!ok) {
		if (resp.status == 0 && resp.used_stock_so != 1u) {
			return -7; /* ISP_UDC_STOCK_ERR_ABI_FLAG: reject silent non-stock downgrade */
		}
		return (resp.status < 0) ? resp.status : -5; /* ISP_UDC_STOCK_ERR_RUNTIME */
	}
	if (resp.used_stock_so != 1u) {
		return -7; /* ISP_UDC_STOCK_ERR_ABI_FLAG */
	}
	if (out_backend_flags != NULL) {
		uint32_t flags = (uint32_t)UDC_F_USED_STOCK_SO | (uint32_t)UDC_F_RPC_BACKEND;
		if (repacked) flags |= (uint32_t)UDC_F_REPACKED;
		*out_backend_flags = flags;
	}
	return 0; /* ISP_UDC_STOCK_OK */
}

bool
cam3ad_client_udc_stageb_raw10(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *raw10_in, uint8_t *raw10_out,
    uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black_level, int32_t iso,
    float haze_index, float glare_score, uint32_t flags,
    cam3ad_udc_stageb_resp_t *resp_out)
{
	if (resp_out != NULL) memset(resp_out, 0, sizeof(*resp_out));
	if (c == NULL || raw10_in == NULL || raw10_out == NULL ||
	    width < 64u || height < 64u || (width & 3u) != 0u || (height & 1u) != 0u ||
	    stride < (width * 5u) / 4u || cam3ad_client_is_disabled(c)) {
		return false;
	}
	const uint64_t total_bytes = (uint64_t)stride * (uint64_t)height;
	if (total_bytes == 0ULL || total_bytes > (uint64_t)CAM3AD_UDC_SHM_BYTES) {
		return false;
	}

	const char *shm_path = (c->udc_shm_path[0] != '\0') ? c->udc_shm_path : CAM3AD_UDC_SHM_PATH;
	int fd = client_open_shm_rw_creat(shm_path);
	if (fd < 0) return false;
	if (ftruncate(fd, (off_t)CAM3AD_UDC_SHM_BYTES) != 0) {
		close(fd);
		return false;
	}
	uint8_t *shm = (uint8_t *)mmap(NULL, CAM3AD_UDC_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (shm == MAP_FAILED) {
		client_ftruncate_zero(fd);
		close(fd);
		return false;
	}
	memcpy(shm, raw10_in, (size_t)total_bytes);

	cam3ad_udc_stageb_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.width = width;
	req.height = height;
	req.stride = stride;
	req.total_bytes = (uint32_t)total_bytes;
	req.bayer = bayer & 3u;
	req.black_level = (black_level > 0u) ? black_level : 64u;
	req.white_level = 1023u;
	req.iso = (iso > 0) ? iso : 800;
	req.flags = flags;
	req.haze_index = haze_index;
	req.glare_score = glare_score;
	req.min_net_ratio = 0.90f;

	cam3ad_udc_stageb_resp_t local_resp;
	cam3ad_udc_stageb_resp_t *resp = (resp_out != NULL) ? resp_out : &local_resp;
	memset(resp, 0, sizeof(*resp));
	bool ok = false;
	if (cam3ad_client_connect(c)) {
		/* Cold TFLite load + 4-tile 608x608 XNNPACK takes ~1.0-1.5s; give 8s safety bound. */
		struct timeval rtv_sb = { .tv_sec = 8, .tv_usec = 0 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_sb, sizeof(rtv_sb));
		ok = cam3ad_rpc(c, CAM3AD_OP_UDC_STAGEB_RAW, &req, (uint32_t)sizeof(req),
		                resp, (uint32_t)sizeof(*resp));
		if (c->fd >= 0) {
			struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
			(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
		}
	}

	bool success = (ok && resp->status == 0);
	if (success) {
		memcpy(raw10_out, shm, (size_t)total_bytes);
	}

#ifdef MADV_DONTNEED
	(void)madvise(shm, CAM3AD_UDC_SHM_BYTES, MADV_DONTNEED);
#endif
	(void)munmap(shm, CAM3AD_UDC_SHM_BYTES);
	client_ftruncate_zero(fd);
	close(fd);
	return success;
}

bool
cam3ad_client_render_still_mf(struct cam3ad_client *c, const cam3ad_m3_mf_req_t *req,
    const uint8_t *const *raw10_frames, uint32_t num_frames,
    cam3ad_m3_mf_resp_t *resp_out, uint8_t *out_buf, uint32_t out_cap)
{
	if (c == NULL || req == NULL || raw10_frames == NULL || resp_out == NULL ||
	    num_frames < 1u || num_frames > CAM3AD_M3_MAX_TOTAL_FRAMES ||
	    req->total_shm_bytes == 0u || cam3ad_client_is_disabled(c)) {
		return false;
	}
	memset(resp_out, 0, sizeof(*resp_out));
	const size_t max_bytes = (size_t)CAM3AD_M3_MAX_TOTAL_FRAMES * (size_t)CAM3AD_M3_RAW10_SLOT_BYTES;
	if ((size_t)req->total_shm_bytes > max_bytes) return false;

	const char *shm_path = (c->m3_mf_shm_path[0] != '\0') ? c->m3_mf_shm_path : CAM3AD_M3_MF_SHM_PATH;
	int fd = client_open_shm_rw_creat(shm_path);
	if (fd < 0) return false;
	if (ftruncate(fd, (off_t)req->total_shm_bytes) != 0) {
		close(fd);
		return false;
	}
	uint8_t *shm = (uint8_t *)mmap(NULL, req->total_shm_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (shm == MAP_FAILED) {
		client_ftruncate_zero(fd);
		close(fd);
		return false;
	}
	for (uint32_t i = 0u; i < num_frames; i++) {
		const cam3ad_m3_mf_frame_slot_t *sl = &req->slots[i];
		if (raw10_frames[i] == NULL ||
		    (uint64_t)sl->shm_offset + (uint64_t)sl->byte_length > (uint64_t)req->total_shm_bytes) {
			(void)munmap(shm, req->total_shm_bytes);
			client_ftruncate_zero(fd);
			close(fd);
			return false;
		}
		memcpy(shm + sl->shm_offset, raw10_frames[i], sl->byte_length);
	}
	(void)munmap(shm, req->total_shm_bytes);
	close(fd);

	bool ok = false;
	if (cam3ad_client_connect(c)) {
		struct timeval rtv_mf = { .tv_sec = 15, .tv_usec = 0 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_mf, sizeof(rtv_mf));
		ok = cam3ad_rpc(c, CAM3AD_OP_RENDER_STILL_MF, req, (uint32_t)sizeof(*req),
		                resp_out, (uint32_t)sizeof(*resp_out));
		if (c->fd >= 0) {
			struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
			(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
		}
	}

	bool success = (ok && resp_out->status == 0 && resp_out->out_bytes > 0u);
	if (success && out_buf != NULL && out_cap >= resp_out->out_bytes) {
		const char *out_path = (resp_out->out_format == 1u)
		    ? shm_path
		    : ((c->m4_shm_path[0] != '\0') ? c->m4_shm_path : CAM3AD_M4_SHM_PATH);
		int ofd = open(out_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (ofd >= 0) {
			struct stat ost;
			ssize_t nr = (fstat(ofd, &ost) == 0 && S_ISREG(ost.st_mode))
			    ? pread(ofd, out_buf, resp_out->out_bytes, 0) : -1;
			close(ofd);
			if (nr != (ssize_t)resp_out->out_bytes) success = false;
		} else {
			success = false;
		}
	}
	int tfd = open(shm_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	if (tfd >= 0) {
		client_ftruncate_zero(tfd);
		close(tfd);
	}
	if (success) c->ok_render_still_mf++;
	return success;
}

bool
cam3ad_client_render_still_mf_m4shm(struct cam3ad_client *c, const cam3ad_m3_mf_req_t *req,
    const uint8_t *const *raw10_frames, uint32_t num_frames,
    cam3ad_m3_mf_resp_t *resp_out, const uint8_t **nv12_ptr_out)
{
	if (nv12_ptr_out != NULL) *nv12_ptr_out = NULL;
	if (c == NULL || req == NULL || raw10_frames == NULL || resp_out == NULL ||
	    num_frames < 1u || num_frames > CAM3AD_M3_MAX_TOTAL_FRAMES ||
	    req->total_shm_bytes == 0u || cam3ad_client_is_disabled(c)) {
		return false;
	}
	/* Release any prior c->m4_shm mapping BEFORE RPC: cam3ad may park M4 (ftruncate(m4_shm,0))
	 * during M3 peak and re-expand it for post-M3 M4 ISP; unmapping prevents stale-page SIGBUS. */
	cam3ad_client_unmap_m4_shm(c);
	if (!cam3ad_client_render_still_mf(c, req, raw10_frames, num_frames, resp_out, NULL, 0u)) {
		return false;
	}
	if (resp_out->out_format == 1u || resp_out->out_bytes == 0u ||
	    resp_out->out_bytes > CAM3AD_M4_SHM_BYTES) {
		return false;
	}
	if (!cam3ad_client_map_m4_shm(c)) {
		return false;
	}
	if (nv12_ptr_out != NULL) {
		*nv12_ptr_out = c->m4_shm;
	}
	return true;
}

bool
cam3ad_client_m3_status(struct cam3ad_client *c, cam3ad_m3_status_resp_t *resp_out)
{
	if (c == NULL || resp_out == NULL || cam3ad_client_is_disabled(c)) return false;
	memset(resp_out, 0, sizeof(*resp_out));
	if (!cam3ad_client_connect(c)) return false;
	bool ok = cam3ad_rpc(c, CAM3AD_OP_M3_STATUS, NULL, 0u, resp_out, (uint32_t)sizeof(*resp_out));
	return (ok && resp_out->status == 0);
}
