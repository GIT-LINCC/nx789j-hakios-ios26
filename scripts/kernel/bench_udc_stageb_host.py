#!/usr/bin/env python3
"""
Offline Stage B UDC Real-Weights Benchmark (libtflite_model_denoised_{528_528,608_608}.so).

Reproduces the exact binary-verified Stock Freeman-Tukey (256/959) variance-stabilizing transform
from libmfnr_network.so::network_preprocess_tile_cpu_func (@0x91ce78..0x91cf68, 0x91d0bc: 256.0f)
and executes all 113 genuine FP32 layers against OV16A1Q XML (camera_id=1) noise + UDC glare and
real OV50E40 low-light RAW10 captures.
"""
import argparse
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_528 = Path("/root/stock_cam_libs_extra/libtflite_model_denoised_528_528.so")
DEFAULT_608 = Path("/root/stock_cam_libs_extra/eea_verified/libtflite_model_denoised_608_608.so")
DEFAULT_RAW = Path("/root/cam_m3_real_raw10/r0_mfnr_f0_raw10.bin")


def ru16(b, o): return struct.unpack_from("<H", b, o)[0]
def ri32(b, o): return struct.unpack_from("<i", b, o)[0]
def ru32(b, o): return struct.unpack_from("<I", b, o)[0]


class FBTable:
    def __init__(self, b, p):
        self.b = b; self.p = p; self.vt = p - ri32(b, p); self.vl = ru16(b, self.vt)
    def foff(self, i):
        o = 4 + 2 * i
        if o >= self.vl: return 0
        f = ru16(self.b, self.vt + o)
        return self.p + f if f else 0
    def u8(self, i, d=0): o = self.foff(i); return self.b[o] if o else d
    def i32(self, i, d=0): o = self.foff(i); return ri32(self.b, o) if o else d
    def u32(self, i, d=0): o = self.foff(i); return ru32(self.b, o) if o else d
    def tbl(self, i): o = self.foff(i); return FBTable(self.b, o + ru32(self.b, o)) if o else None
    def vtbl(self, i):
        o = self.foff(i)
        if not o: return []
        vp = o + ru32(self.b, o); n = ru32(self.b, vp)
        return [FBTable(self.b, vp + 4 + 4 * k + ru32(self.b, vp + 4 + 4 * k)) for k in range(n)]
    def vi32(self, i):
        o = self.foff(i)
        if not o: return []
        vp = o + ru32(self.b, o); n = ru32(self.b, vp)
        return [ri32(self.b, vp + 4 + 4 * k) for k in range(n)]
    def vbytes(self, i):
        o = self.foff(i)
        if not o: return b""
        vp = o + ru32(self.b, o); n = ru32(self.b, vp)
        return self.b[vp + 4 : vp + 4 + n]


def export_model_bin(so_path: Path, out_bin: Path):
    raw = so_path.read_bytes()
    tfl3 = raw.find(b"TFL3")
    assert tfl3 >= 4, f"TFL3 magic missing in {so_path}"
    fb = raw[tfl3 - 4 :]
    m = FBTable(fb, ru32(fb, 0))
    opcodes = [o.i32(3, 0) or o.u8(0, 0) for o in m.vtbl(1)]
    bufs = m.vtbl(4); sg = m.vtbl(2)[0]; tensors = sg.vtbl(0)
    inputs = sg.vi32(1); outputs = sg.vi32(2); ops = sg.vtbl(3)
    OC_MAP = {0: 0, 3: 1, 4: 2, 67: 3}
    weight_blob = bytearray(); t_recs = []
    for t in tensors:
        sh = t.vi32(0)
        sh4 = sh if len(sh) == 4 else ([sh[0], 1, 1, 1] if len(sh) == 1 else [1, 1, 1, 1])
        bi = t.u32(2, 0)
        bdata = bufs[bi].vbytes(0) if bi < len(bufs) else b""
        if bdata:
            while len(weight_blob) & 15: weight_blob.append(0)
            woff = len(weight_blob); weight_blob.extend(bdata); wlen = len(bdata)
        else:
            woff = wlen = 0
        t_recs.append((sh4[0], sh4[1], sh4[2], sh4[3], t.u8(1, 0), woff, wlen))
    op_recs = []
    for op in ops:
        oc = OC_MAP[opcodes[op.u32(0, 0)]]; ins = op.vi32(1); outs = op.vi32(2); opt = op.tbl(4)
        pad = sw = sh = act = 0
        if oc == 1: pad = opt.u8(0, 0); sw = opt.i32(1, 1); sh = opt.i32(2, 1); act = opt.u8(3, 0)
        elif oc == 2: pad = opt.u8(0, 0); sw = opt.i32(1, 1); sh = opt.i32(2, 1); act = opt.u8(4, 0)
        elif oc == 0: act = opt.u8(0, 0) if opt else 0
        elif oc == 3: pad = opt.u8(0, 0); sw = opt.i32(1, 1); sh = opt.i32(2, 1); act = opt.u8(3, 0)
        in4 = [ins[i] if i < len(ins) else -1 for i in range(4)]
        op_recs.append((oc, in4[0], in4[1], in4[2], in4[3], outs[0], pad, sw, sh, act))
    with open(out_bin, "wb") as f:
        f.write(struct.pack("<6I", 0x54464C42, len(t_recs), len(op_recs), inputs[0], outputs[0], len(weight_blob)))
        for r in t_recs: f.write(struct.pack("<7i", *r))
        for r in op_recs: f.write(struct.pack("<10i", *r))
        f.write(weight_blob)


C_BENCH_SRC = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct { int32_t d0,d1,d2,d3,dtype,woff,wlen; } tensor_desc_t;
typedef struct { int32_t oc,in0,in1,in2,in3,out0,pad,sw,sh,act; } op_desc_t;
typedef struct {
    uint32_t num_tensors, num_ops, in_idx, out_idx, weight_bytes;
    tensor_desc_t *tensors; op_desc_t *ops; uint8_t *weights;
    int32_t *last_use; float **bufs; size_t live_bytes, peak_act_bytes;
} model_t;

static double now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}
static uint32_t read_vmhwm_kb(void) {
    FILE *fp = fopen("/proc/self/status", "r"); if (!fp) return 0u;
    char line[256]; uint32_t kb = 0u;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "VmHWM:", 6) == 0) { (void)sscanf(line + 6, "%u", &kb); break; }
    }
    fclose(fp); return kb;
}
static size_t te(const tensor_desc_t *t) { return (size_t)t->d0*t->d1*t->d2*t->d3; }
static bool load_model(const char *path, model_t *m) {
    memset(m, 0, sizeof(*m));
    FILE *fp = fopen(path, "rb"); if (!fp) return false;
    uint32_t h[6]; if (fread(h,4,6,fp)!=6 || h[0]!=0x54464C42u) { fclose(fp); return false; }
    m->num_tensors=h[1]; m->num_ops=h[2]; m->in_idx=h[3]; m->out_idx=h[4]; m->weight_bytes=h[5];
    m->tensors=malloc(m->num_tensors*sizeof(tensor_desc_t));
    m->ops=malloc(m->num_ops*sizeof(op_desc_t));
    m->weights=malloc(m->weight_bytes);
    m->last_use=malloc(m->num_tensors*sizeof(int32_t));
    m->bufs=calloc(m->num_tensors,sizeof(float*));
    assert(fread(m->tensors,sizeof(tensor_desc_t),m->num_tensors,fp)==m->num_tensors);
    assert(fread(m->ops,sizeof(op_desc_t),m->num_ops,fp)==m->num_ops);
    assert(fread(m->weights,1,m->weight_bytes,fp)==m->weight_bytes);
    fclose(fp);
    for(uint32_t i=0;i<m->num_tensors;i++) m->last_use[i]=-1;
    for(uint32_t oi=0;oi<m->num_ops;oi++){
        int32_t ins[4]={m->ops[oi].in0,m->ops[oi].in1,m->ops[oi].in2,m->ops[oi].in3};
        for(int k=0;k<4;k++) if(ins[k]>=0) m->last_use[ins[k]]=(int32_t)oi;
    }
    m->last_use[m->out_idx]=(int32_t)m->num_ops;
    return true;
}
static void free_model(model_t *m) {
    free(m->tensors); free(m->ops); free(m->weights); free(m->last_use); free(m->bufs);
}
static float *alloc_act(model_t *m, int32_t ti) {
    size_t b = te(&m->tensors[ti]) * 4u;
    float *p = aligned_alloc(64, (b + 63u) & ~63u); assert(p);
    m->bufs[ti] = p; m->live_bytes += b;
    if (m->live_bytes > m->peak_act_bytes) m->peak_act_bytes = m->live_bytes;
    return p;
}
static void free_act(model_t *m, int32_t ti) {
    if (m->bufs[ti] && m->tensors[ti].wlen == 0) {
        size_t b = te(&m->tensors[ti]) * 4u; free(m->bufs[ti]); m->bufs[ti] = NULL; m->live_bytes -= b;
    }
}

typedef struct { int tid,nt; const op_desc_t *op; const tensor_desc_t *ti,*tw,*to; const float *in,*w,*b; float *out; } wa_t;
static void *w_conv(void *a0){
    wa_t *a=a0; int H=a->ti->d1,W=a->ti->d2,Ci=a->ti->d3,Ho=a->to->d1,Wo=a->to->d2,Co=a->to->d3,Kh=a->tw->d1,Kw=a->tw->d2;
    int sw=a->op->sw,sh=a->op->sh,ph=(a->op->pad==0)?(((Ho-1)*sh+Kh-H)>0?((Ho-1)*sh+Kh-H)/2:0):0;
    int pw=(a->op->pad==0)?(((Wo-1)*sw+Kw-W)>0?((Wo-1)*sw+Kw-W)/2:0):0;
    int y0=Ho*a->tid/a->nt,y1=Ho*(a->tid+1)/a->nt,relu=(a->op->act==1);
    if (Kh == 1 && Kw == 1 && sw == 1 && sh == 1) {
        for(int y=y0;y<y1;y++) for(int x=0;x<Wo;x++){
            const float *ip=a->in+((size_t)y*W+x)*Ci; float *op=a->out+((size_t)y*Wo+x)*Co;
            for(int co=0;co<Co;co++){
                const float *wp=a->w+(size_t)co*Ci; float s=a->b?a->b[co]:0.0f;
                for(int ci=0;ci<Ci;ci++) s+=ip[ci]*wp[ci];
                op[co]=(relu&&s<0.0f)?0.0f:s;
            }
        }
    } else {
        for(int y=y0;y<y1;y++) for(int x=0;x<Wo;x++){
            float *op=a->out+((size_t)y*Wo+x)*Co;
            for(int co=0;co<Co;co++){
                const float *wc=a->w+(size_t)co*Kh*Kw*Ci; float s=a->b?a->b[co]:0.0f;
                for(int ky=0;ky<Kh;ky++){ int iy=y*sh+ky-ph; if((unsigned)iy>=(unsigned)H) continue;
                    for(int kx=0;kx<Kw;kx++){ int ix=x*sw+kx-pw; if((unsigned)ix>=(unsigned)W) continue;
                        const float *ip=a->in+((size_t)iy*W+ix)*Ci, *wp=wc+((size_t)ky*Kw+kx)*Ci;
                        for(int ci=0;ci<Ci;ci++) s+=ip[ci]*wp[ci];
                    }
                }
                op[co]=(relu&&s<0.0f)?0.0f:s;
            }
        }
    }
    return NULL;
}
static void *w_dw(void *a0){
    wa_t *a=a0; int H=a->ti->d1,W=a->ti->d2,C=a->ti->d3,Ho=a->to->d1,Wo=a->to->d2,Kh=a->tw->d1,Kw=a->tw->d2;
    int sw=a->op->sw,sh=a->op->sh,ph=(a->op->pad==0)?(((Ho-1)*sh+Kh-H)>0?((Ho-1)*sh+Kh-H)/2:0):0;
    int pw=(a->op->pad==0)?(((Wo-1)*sw+Kw-W)>0?((Wo-1)*sw+Kw-W)/2:0):0;
    int y0=Ho*a->tid/a->nt,y1=Ho*(a->tid+1)/a->nt,relu=(a->op->act==1);
    for(int y=y0;y<y1;y++) for(int x=0;x<Wo;x++){
        float *op=a->out+((size_t)y*Wo+x)*C;
        if(a->b) memcpy(op,a->b,(size_t)C*4); else memset(op,0,(size_t)C*4);
        for(int ky=0;ky<Kh;ky++){ int iy=y*sh+ky-ph; if((unsigned)iy>=(unsigned)H) continue;
            for(int kx=0;kx<Kw;kx++){ int ix=x*sw+kx-pw; if((unsigned)ix>=(unsigned)W) continue;
                const float *ip=a->in+((size_t)iy*W+ix)*C, *wp=a->w+((size_t)ky*Kw+kx)*C;
                for(int c=0;c<C;c++) op[c]+=ip[c]*wp[c];
            }
        }
        if(relu) for(int c=0;c<C;c++) if(op[c]<0.0f) op[c]=0.0f;
    }
    return NULL;
}
static void *w_tc(void *a0){
    wa_t *a=a0; int H=a->ti->d1,W=a->ti->d2,Ci=a->ti->d3,Ho=a->to->d1,Wo=a->to->d2,Co=a->to->d3,Kh=a->tw->d1,Kw=a->tw->d2;
    int y0=H*a->tid/a->nt,y1=H*(a->tid+1)/a->nt,relu=(a->op->act==1);
    for(int iy=y0;iy<y1;iy++) for(int ix=0;ix<W;ix++){
        const float *ip=a->in+((size_t)iy*W+ix)*Ci;
        for(int ky=0;ky<Kh;ky++){ int oy=iy*2+ky; if(oy>=Ho) continue;
            for(int kx=0;kx<Kw;kx++){ int ox=ix*2+kx; if(ox>=Wo) continue;
                float *op=a->out+((size_t)oy*Wo+ox)*Co;
                for(int co=0;co<Co;co++){
                    const float *wp=a->w+(((size_t)co*Kh+ky)*Kw+kx)*Ci; float s=a->b?a->b[co]:0.0f;
                    for(int ci=0;ci<Ci;ci++) s+=ip[ci]*wp[ci];
                    op[co]=(relu&&s<0.0f)?0.0f:s;
                }
            }
        }
    }
    return NULL;
}
static void run_tile(model_t *m, const float *in_t, float *out_t, int nt){
    for(uint32_t i=0;i<m->num_tensors;i++) m->bufs[i]=(m->tensors[i].wlen>0)?(float*)(m->weights+m->tensors[i].woff):NULL;
    m->live_bytes=0;
    float *ib=alloc_act(m,(int32_t)m->in_idx); memcpy(ib,in_t,te(&m->tensors[m->in_idx])*4);
    pthread_t th[16]; wa_t wa[16];
    for(uint32_t oi=0;oi<m->num_ops;oi++){
        const op_desc_t *op=&m->ops[oi];
        float *ob=alloc_act(m,op->out0);
        if(op->oc==0){
            const float *p0=m->bufs[op->in0],*p1=m->bufs[op->in1]; size_t no=te(&m->tensors[op->out0]);
            for(size_t i=0;i<no;i++){ float v=p0[i]+p1[i]; ob[i]=(op->act==1&&v<0.0f)?0.0f:v; }
        } else {
            int it=(op->oc==3)?op->in2:op->in0, wt=op->in1, bt=(op->oc==3)?op->in3:op->in2;
            void *(*fn)(void*)=(op->oc==1)?w_conv:(op->oc==2)?w_dw:w_tc;
            for(int t=0;t<nt;t++) wa[t]=(wa_t){t,nt,op,&m->tensors[it],&m->tensors[wt],&m->tensors[op->out0],m->bufs[it],m->bufs[wt],bt>=0?m->bufs[bt]:NULL,ob};
            if (nt==1) fn(&wa[0]);
            else {
                for(int t=1;t<nt;t++) pthread_create(&th[t],NULL,fn,&wa[t]);
                fn(&wa[0]);
                for(int t=1;t<nt;t++) pthread_join(th[t],NULL);
            }
        }
        int32_t ins[4]={op->in0,op->in1,op->in2,op->in3};
        for(int k=0;k<4;k++) if(ins[k]>=0 && m->last_use[ins[k]]==(int32_t)oi) free_act(m,ins[k]);
    }
    memcpy(out_t, m->bufs[m->out_idx], te(&m->tensors[m->out_idx])*4);
    free_act(m,(int32_t)m->out_idx);
}

static const float BL = 64.0f, RANGE = 959.0f, FT_SCALE = 256.0f / 959.0f;
static const float K1_UDC = 0.0006155879892700972f, K2_UDC = 0.006329710337662275f;
static const float S1_UDC = 2.3486753656424665e-7f, S2_UDC = 0.0020021984650020613f, S3_UDC = 0.11683027604183581f;
static const float K1_OV50 = 0.000418269915f, K2_OV50 = 0.013188102514f;
static const float S1_OV50 = 2.97415418e-7f, S2_OV50 = -0.000172424117f, S3_OV50 = 0.467068619f;

static void stock_ft_denoise_tile(model_t *m, const float *noisy_norm, float *den_norm,
                                  size_t n4, float k_cam, float s2_cam, float min_net_ratio,
                                  int nt, double *ms_out) {
    float *zin = malloc(n4 * 4u), *zout = malloc(n4 * 4u);
    const float q = s2_cam / (k_cam * k_cam);
    for (size_t i = 0; i < n4; i++) {
        float x_dn = fmaxf(0.0f, noisy_norm[i] * RANGE);
        float u = x_dn / k_cam + q;
        zin[i] = (sqrtf(fmaxf(0.0f, u)) + sqrtf(fmaxf(0.0f, u + 1.0f))) * FT_SCALE;
    }
    double t0 = now_ms();
    run_tile(m, zin, zout, nt);
    if (ms_out) *ms_out = now_ms() - t0;
    for (size_t i = 0; i < n4; i++) {
        float z_hat = (zin[i] + zout[i]) / FT_SCALE;
        float u_hat = (z_hat > 1.0f) ? (0.25f * (z_hat - 1.0f / z_hat) * (z_hat - 1.0f / z_hat)) : 0.0f;
        float x_hat = fmaxf(0.0f, (u_hat - q) * k_cam) / RANGE;
        if (x_hat > 1.0f) x_hat = 1.0f;
        den_norm[i] = min_net_ratio * x_hat + (1.0f - min_net_ratio) * noisy_norm[i];
    }
    free(zin); free(zout);
}

static uint64_t g_rng = 0x123456789abcdef1ULL;
static double nrand01(void) {
    uint64_t x = g_rng; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; g_rng = x;
    double u1 = (double)(x * 2685821657736338717ULL >> 11) * (1.0 / 9007199254740992.0);
    if (u1 < 1e-12) u1 = 1e-12;
    x = g_rng; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; g_rng = x;
    double u2 = (double)(x * 2685821657736338717ULL >> 11) * (1.0 / 9007199254740992.0);
    return sqrt(-2.0 * log(u1)) * cos(6.283185307179586 * u2);
}

static void generate_clean_udc_phantom(float *b4, int H, int W) {
    for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) {
        float fx = (float)x / W, fy = (float)y / H;
        float r = 0.08f + 0.35f * fx, g = 0.08f + 0.32f * fy, b = 0.10f + 0.28f * (1.0f - fx);
        float dx = (fx - 0.5f) / 0.22f, dy = (fy - 0.48f) / 0.30f;
        if (dx*dx + dy*dy < 1.0f) {
            float sh = 0.85f + 0.15f * cosf(dx * 1.5f);
            r = 0.52f * sh; g = 0.36f * sh; b = 0.26f * sh;
            if (fabsf(fy - 0.40f) < 0.03f && fabsf(fx - 0.42f) < 0.05f) {
                float bar = 0.5f + 0.5f * sinf((float)x * 1.1f);
                r *= 0.35f + 0.65f * bar; g *= 0.35f + 0.65f * bar; b *= 0.35f + 0.65f * bar;
            }
        }
        if (x >= 48 && x < 176 && y >= 48 && y < 176) {
            float v = (((x / 4) + (y / 4)) & 1) ? 0.68f : 0.12f;
            r = v; g = v * 0.98f; b = v * 0.95f;
        }
        if (x >= W - 176 && y >= H - 176) { r = 0.05f; g = 0.05f; b = 0.05f; }
        size_t i = ((size_t)y * W + x) * 4u;
        b4[i]=r; b4[i+1]=g; b4[i+2]=g; b4[i+3]=b;
    }
}

static void bayer4_to_srgb(const float *b4, float *rgb, int H, int W) {
    for (int i = 0; i < H * W; i++) {
        float r = fmaxf(0.0f, fminf(1.0f, b4[i*4+0]));
        float g = fmaxf(0.0f, fminf(1.0f, 0.5f * (b4[i*4+1] + b4[i*4+2])));
        float b = fmaxf(0.0f, fminf(1.0f, b4[i*4+3]));
        rgb[i*3+0] = powf(r, 1.0f/2.2f);
        rgb[i*3+1] = powf(g, 1.0f/2.2f);
        rgb[i*3+2] = powf(b, 1.0f/2.2f);
    }
}

static void stage_a_udc_dehaze_rgb(const float *in_rgb, float *out_rgb, int H, int W) {
    uint32_t hist[256] = {0};
    for (int i = 0; i < H * W; i++) {
        float mn = fminf(in_rgb[i*3+0], fminf(in_rgb[i*3+1], in_rgb[i*3+2]));
        int b = (int)(mn * 255.0f + 0.5f);
        if (b < 0) b = 0; if (b > 255) b = 255;
        hist[b]++;
    }
    uint32_t tgt = (uint32_t)(H * W * 0.05), acc = 0; int fb = 0;
    for (int b = 0; b < 256; b++) { acc += hist[b]; if (acc >= tgt) { fb = b; break; } }
    float fv = (float)fb / 255.0f * 0.85f;
    float inv = (fv < 0.5f) ? (1.0f / (1.0f - fv)) : 2.0f;
    for (int i = 0; i < H * W * 3; i++) {
        float v = (in_rgb[i] - fv) * inv;
        out_rgb[i] = fmaxf(0.0f, fminf(1.0f, v));
    }
}

static void metrics_rgb(const float *ref, const float *est, int H, int W,
                        float *psnr_o, float *ssim_o, float *edge_o, float *sh_std_o) {
    double mse = 0.0; size_t cnt = 0;
    for (int y = 16; y < H - 16; y++) for (int x = 16; x < W - 16; x++) {
        size_t i = ((size_t)y * W + x) * 3u;
        for (int c = 0; c < 3; c++) { double d = ref[i+c] - est[i+c]; mse += d * d; cnt++; }
    }
    mse /= cnt;
    *psnr_o = (mse > 1e-12) ? (float)(10.0 * log10(1.0 / mse)) : 99.0f;

    double ss = 0.0; int blk = 0; const double c1 = 1e-4, c2 = 9e-4;
    for (int y = 16; y + 8 <= H - 16; y += 8) for (int x = 16; x + 8 <= W - 16; x += 8) {
        double mr = 0, me = 0;
        for (int dy = 0; dy < 8; dy++) for (int dx = 0; dx < 8; dx++) {
            size_t i = ((size_t)(y+dy)*W+(x+dx))*3u;
            mr += (ref[i]+ref[i+1]+ref[i+2])/3.0; me += (est[i]+est[i+1]+est[i+2])/3.0;
        }
        mr /= 64.0; me /= 64.0;
        double vr = 0, ve = 0, vre = 0;
        for (int dy = 0; dy < 8; dy++) for (int dx = 0; dx < 8; dx++) {
            size_t i = ((size_t)(y+dy)*W+(x+dx))*3u;
            double a = (ref[i]+ref[i+1]+ref[i+2])/3.0 - mr;
            double b = (est[i]+est[i+1]+est[i+2])/3.0 - me;
            vr += a*a; ve += b*b; vre += a*b;
        }
        vr /= 63.0; ve /= 63.0; vre /= 63.0;
        ss += ((2*mr*me+c1)*(2*vre+c2)) / ((mr*mr+me*me+c1)*(vr+ve+c2));
        blk++;
    }
    *ssim_o = (float)(ss / blk);

    double er = 0, ee = 0;
    for (int y = 52; y < 172; y++) for (int x = 52; x < 172; x++) {
        size_t i = ((size_t)y*W+x)*3u + 1u;
        er += fabs(ref[i+3]-ref[i]) + fabs(ref[i+W*3]-ref[i]);
        ee += fabs(est[i+3]-est[i]) + fabs(est[i+W*3]-est[i]);
    }
    *edge_o = (er > 1e-6) ? (float)(ee / er) : 1.0f;

    double sm = 0, sv = 0; int sc = 0;
    for (int y = H-160; y < H-24; y++) for (int x = W-160; x < W-24; x++) { sm += est[((size_t)y*W+x)*3u+1u]*255.0; sc++; }
    sm /= sc;
    for (int y = H-160; y < H-24; y++) for (int x = W-160; x < W-24; x++) { double d = est[((size_t)y*W+x)*3u+1u]*255.0 - sm; sv += d*d; }
    *sh_std_o = (float)sqrt(sv / sc);
}

int main(int argc, char **argv) {
    assert(argc >= 3);
    int nt = 8;
    model_t m528; assert(load_model(argv[1], &m528));
    const int H = 528, W = 528; const size_t n4 = (size_t)H * W * 4u;
    float *clean_b4 = malloc(n4*4), *noisy_b4 = malloc(n4*4), *den_b4 = malloc(n4*4);
    float *rgb_ref = malloc((size_t)H*W*3*4), *rgb_p0 = malloc((size_t)H*W*3*4);
    float *rgb_p1  = malloc((size_t)H*W*3*4), *rgb_p2 = malloc((size_t)H*W*3*4);

    generate_clean_udc_phantom(clean_b4, H, W);
    bayer4_to_srgb(clean_b4, rgb_ref, H, W);

    const float isos[3] = { 200.0f, 800.0f, 1550.0f };
    double tile528_ms = 0.0;
    for (int ii = 0; ii < 3; ii++) {
        float iso = isos[ii];
        float k_cam = K1_UDC * iso + K2_UDC;
        float s2_cam = fmaxf(0.0f, S1_UDC * iso * iso + S2_UDC * iso + S3_UDC);
        for (size_t i = 0; i < n4; i++) {
            float x_dn = clean_b4[i] * RANGE;
            float y_dn = x_dn + (float)(sqrt(fmax(0.0, k_cam * x_dn + s2_cam)) * nrand01());
            noisy_b4[i] = fmaxf(0.0f, fminf(RANGE, y_dn)) / RANGE;
        }
        double ms_a = 0.0;
        stock_ft_denoise_tile(&m528, noisy_b4, den_b4, n4, k_cam, s2_cam, 0.90f, nt, &ms_a);
        bayer4_to_srgb(noisy_b4, rgb_p0, H, W);
        bayer4_to_srgb(den_b4, rgb_p2, H, W);
        float r0p, r0s, r0e, r0n, r2p, r2s, r2e, r2n;
        metrics_rgb(rgb_ref, rgb_p0, H, W, &r0p, &r0s, &r0e, &r0n);
        metrics_rgb(rgb_ref, rgb_p2, H, W, &r2p, &r2s, &r2e, &r2n);
        assert(r2p > r0p + 5.0f && r2s > r0s && r2e >= 0.95f && r2e <= 1.15f);

        for (size_t i = 0; i < n4; i++) {
            float sig = clean_b4[i] * 0.92f + 0.08f;
            float x_dn = sig * RANGE;
            float y_dn = x_dn + (float)(sqrt(fmax(0.0, k_cam * x_dn + s2_cam)) * nrand01());
            noisy_b4[i] = fmaxf(0.0f, fminf(RANGE, y_dn)) / RANGE;
        }
        double ms_b = 0.0;
        stock_ft_denoise_tile(&m528, noisy_b4, den_b4, n4, k_cam, s2_cam, 0.90f, nt, &ms_b);
        tile528_ms = ms_b;
        bayer4_to_srgb(noisy_b4, rgb_p0, H, W);
        stage_a_udc_dehaze_rgb(rgb_p0, rgb_p1, H, W);
        bayer4_to_srgb(den_b4, rgb_p2, H, W);
        stage_a_udc_dehaze_rgb(rgb_p2, rgb_p2, H, W);
        float p1p,p1s,p1e,p1n, p2p,p2s,p2e,p2n;
        metrics_rgb(rgb_ref, rgb_p1, H, W, &p1p, &p1s, &p1e, &p1n);
        metrics_rgb(rgb_ref, rgb_p2, H, W, &p2p, &p2s, &p2e, &p2n);
        double snr_udc = 20.0 * log10(fmax(p1n, 1e-4) / fmax(p2n, 1e-4));
        assert(p2s > p1s && snr_udc > 15.0);
        printf("ISO %4.0f: RAW PSNR %5.2f->%5.2f (%+.2fdB) | UDC SSIM %.4f->%.4f (%+.4f) sh_std %.2f->%.2f (SNR %+.2fdB) tile=%.0fms\n",
               iso, r0p, r2p, r2p-r0p, p1s, p2s, p2s-p1s, p1n, p2n, snr_udc, ms_b);
    }

    if (argc >= 4) {
        FILE *rf = fopen(argv[3], "rb");
        if (rf) {
            const uint32_t RW=4096u, RH=3072u, RSTRIDE=5120u;
            uint8_t *raw10 = malloc((size_t)RSTRIDE * RH);
            assert(fread(raw10, 1, (size_t)RSTRIDE * RH, rf) == (size_t)RSTRIDE * RH);
            fclose(rf);
            const uint32_t cx = (RW - 1056u)/2u, cy = (RH - 1056u)/2u;
            for (int y=0; y<H; y++) {
                const uint8_t *r0 = raw10 + (size_t)(cy + (uint32_t)y*2u)*RSTRIDE;
                const uint8_t *r1 = raw10 + (size_t)(cy + (uint32_t)y*2u + 1u)*RSTRIDE;
                for (int x=0; x<W; x++) {
                    uint32_t px = cx + (uint32_t)x*2u; size_t g0 = (size_t)(px>>2)*5u; uint32_t sub = px&3u;
                    uint16_t p00=(uint16_t)(((uint16_t)r0[g0+sub]<<2)|((r0[g0+4]>>(sub*2u))&3u));
                    uint16_t p01=(uint16_t)(((uint16_t)r0[g0+sub+1u]<<2)|((r0[g0+4]>>((sub+1u)*2u))&3u));
                    uint16_t p10=(uint16_t)(((uint16_t)r1[g0+sub]<<2)|((r1[g0+4]>>(sub*2u))&3u));
                    uint16_t p11=(uint16_t)(((uint16_t)r1[g0+sub+1u]<<2)|((r1[g0+4]>>((sub+1u)*2u))&3u));
                    size_t i = ((size_t)y*W+x)*4u;
                    noisy_b4[i+0]=fmaxf(0.0f,(p00-BL)/RANGE); noisy_b4[i+1]=fmaxf(0.0f,(p01-BL)/RANGE);
                    noisy_b4[i+2]=fmaxf(0.0f,(p10-BL)/RANGE); noisy_b4[i+3]=fmaxf(0.0f,(p11-BL)/RANGE);
                }
            }
            free(raw10);
            float k_ov = K1_OV50 * 1600.0f + K2_OV50;
            float s2_ov = fmaxf(0.0f, S1_OV50*1600.0f*1600.0f + S2_OV50*1600.0f + S3_OV50);
            stock_ft_denoise_tile(&m528, noisy_b4, den_b4, n4, k_ov, s2_ov, 0.85f, nt, NULL);
            double lin=0, lout=0; int cnt=0;
            for (int y=16; y<H-16; y++) for (int x=16; x<W-16; x++) {
                size_t i = ((size_t)y*W+x)*4u + 1u;
                lin  += fabs(4*noisy_b4[i]-noisy_b4[i-4]-noisy_b4[i+4]-noisy_b4[i-W*4]-noisy_b4[i+W*4])*RANGE;
                lout += fabs(4*den_b4[i]  -den_b4[i-4]  -den_b4[i+4]  -den_b4[i-W*4]  -den_b4[i+W*4])*RANGE;
                cnt++;
            }
            double snr_real = 20.0*log10((lin/cnt)/fmax(lout/cnt,1e-6));
            assert(snr_real > 6.0);
            printf("REAL_RAW10: Laplacian %.2f->%.2f DN (SNR %+.2fdB)\n", lin/cnt, lout/cnt, snr_real);
        }
    }

    model_t m608; assert(load_model(argv[2], &m608));
    float *i6 = calloc(608*608*4, 4), *o6 = calloc(608*608*4, 4);
    double t6 = now_ms(); run_tile(&m608, i6, o6, nt); double ms608 = now_ms() - t6;
    printf("TIMING: 528=%.0fms(6t=%.0fms,act=%.2fMiB) 608=%.0fms(4t=%.0fms,act=%.2fMiB) VmHWM=%.2fMiB\n",
           tile528_ms, tile528_ms*6.0, (double)m528.peak_act_bytes/(1024.0*1024.0),
           ms608, ms608*4.0, (double)m608.peak_act_bytes/(1024.0*1024.0), (double)read_vmhwm_kb()/1024.0);
    printf("BENCH_UDC_STAGEB_HOST_ALL_PASS\n");
    free(i6); free(o6); free_model(&m528); free_model(&m608);
    free(clean_b4); free(noisy_b4); free(den_b4); free(rgb_ref); free(rgb_p0); free(rgb_p1); free(rgb_p2);
    return 0;
}
'''


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-528", type=Path, default=DEFAULT_528)
    ap.add_argument("--model-608", type=Path, default=DEFAULT_608)
    ap.add_argument("--real-raw", type=Path, default=DEFAULT_RAW)
    args = ap.parse_args()
    if not args.model_528.exists() or not args.model_608.exists():
        print("SKIP: stock denoised_{528_528,608_608}.so not present on this host")
        return 0
    with tempfile.TemporaryDirectory(prefix="udc_stageb_") as td:
        tdp = Path(td)
        b528 = tdp / "m528.bin"; b608 = tdp / "m608.bin"
        export_model_bin(args.model_528, b528)
        export_model_bin(args.model_608, b608)
        c_file = tdp / "bench.c"; exe = tdp / "bench"
        c_file.write_text(C_BENCH_SRC, encoding="utf-8")
        subprocess.run(["clang", "-std=c11", "-O3", "-march=native", "-ffast-math", "-Wall", "-Wextra", "-Werror",
                        str(c_file), "-lm", "-lpthread", "-o", str(exe)], check=True)
        raw_arg = [str(args.real_raw)] if args.real_raw.exists() else []
        subprocess.run([str(exe), str(b528), str(b608)] + raw_arg, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
