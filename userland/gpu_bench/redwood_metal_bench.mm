// SPDX-License-Identifier: MIT
// redwood_metal_bench.mm - Native iOS Metal 4-Pass High-Load 3D PBR Benchmark & Live App
// (2048x2048 Shadow Map + 1216x2688 RGBA16F HDR GGX PBR + 65536 Particle Compute + Bloom/ACES)
//
// Modes:
//   --headless [--frames N] [--width W] [--height H] [--seg S] [--instances K] [--complexity C] [--json]
//     Automated CLI benchmark (runs via hotd/COM7 without UIKit).
//   (no --headless)
//     Full-screen UIKit + CAMetalLayer real-time 120Hz 3D PBR app with live FPS/GPU HUD.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <UIKit/UIKit.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <time.h>

struct FrameUniforms {
    float time;
    float aspect;
    uint32_t segU;
    uint32_t segV;
    uint32_t instances;
    uint32_t complexity;
    float lightPos[4];
    float lightDir[4];
    float camOrbit[4]; /* yaw, pitch, zoom, pad */
};

struct ParticlePush {
    float dt;
    float time;
    uint32_t count;
    uint32_t substeps;
};

static NSString *const kRedwoodBenchMSL = @R"MSL(
#include <metal_stdlib>
using namespace metal;

struct FrameUniforms {
    float time;
    float aspect;
    uint  segU;
    uint  segV;
    uint  instances;
    uint  complexity;
    float4 lightPos;
    float4 lightDir;
    float4 camOrbit;
};

struct ParticlePush {
    float dt;
    float time;
    uint  count;
    uint  substeps;
};

constant float PI = 3.14159265359f;

static float3 torusPoint(float u, float v, float R, float r, float time) {
    float a = u * 2.0f * PI;
    float b = v * 2.0f * PI + a;
    float wave = 0.08f * sin(5.0f * a + time * 1.7f) * cos(3.0f * b);
    float rr = r + wave;
    float c = R + rr * cos(b);
    return float3(c * cos(a), rr * sin(b), c * sin(a));
}

static void evalSurface(uint vid, uint iid, constant FrameUniforms &u,
                        thread float3 &worldPos, thread float3 &worldNormal,
                        thread float3 &albedo, thread float2 &mat) {
    uint quadIdx = vid / 6u;
    uint corner  = vid % 6u;
    uint iu = quadIdx % u.segU;
    uint iv = quadIdx / u.segU;
    uint du = (corner == 1u || corner == 2u || corner == 4u) ? 1u : 0u;
    uint dv = (corner == 2u || corner == 4u || corner == 5u) ? 1u : 0u;

    float fu = float(iu + du) / float(u.segU);
    float fv = float(iv + dv) / float(u.segV);

    uint cols = 4u;
    uint gx = iid % cols;
    uint gy = iid / cols;
    float fx = (float(gx) - 1.5f) * 1.55f;
    float fy = (float(gy) - 1.5f) * 1.85f;
    float fz = -6.8f - 0.55f * sin(u.time * 0.9f + float(iid) * 0.7f);

    float phase = u.time * (0.6f + 0.07f * float(iid)) + float(iid) * 1.13f;
    float3 p = torusPoint(fu, fv, 0.52f, 0.21f, u.time);
    float eps = 0.002f;
    float3 pu = torusPoint(fu + eps, fv, 0.52f, 0.21f, u.time) - p;
    float3 pv = torusPoint(fu, fv + eps, 0.52f, 0.21f, u.time) - p;
    float3 n = normalize(cross(pv, pu));

    float ca = cos(phase), sa = sin(phase);
    float cb = cos(phase * 0.63f), sb = sin(phase * 0.63f);
    float3x3 ry = float3x3(float3(ca, 0.0f, sa), float3(0.0f, 1.0f, 0.0f), float3(-sa, 0.0f, ca));
    float3x3 rx = float3x3(float3(1.0f, 0.0f, 0.0f), float3(0.0f, cb, -sb), float3(0.0f, sb, cb));
    float3x3 rot = ry * rx;

    worldPos = rot * p + float3(fx, fy, fz);
    worldNormal = normalize(rot * n);

    float hue = fract(float(iid) * 0.16180339f + 0.08f);
    albedo = 0.25f + 0.65f * clamp(abs(fract(hue + float3(0.0f, 0.667f, 0.333f)) * 6.0f - 3.0f) - 1.0f, 0.0f, 1.0f);
    mat = float2(0.15f + 0.80f * float(iid & 3u) / 3.0f, 0.12f + 0.65f * float((iid >> 2u) & 3u) / 3.0f);
}

static float3 applyCameraOrbit(float3 wp, float4 camOrbit) {
    float3 center = float3(0.0f, 0.0f, -6.8f);
    float3 rel = wp - center;
    float cy = cos(camOrbit.x), sy = sin(camOrbit.x);
    float cp = cos(camOrbit.y), sp = sin(camOrbit.y);
    float3 ry = float3(cy * rel.x + sy * rel.z, rel.y, -sy * rel.x + cy * rel.z);
    float3 rp = float3(ry.x, cp * ry.y - sp * ry.z, sp * ry.y + cp * ry.z);
    float zoom = max(camOrbit.z, 0.35f);
    return rp + float3(0.0f, 0.0f, -6.8f / zoom);
}

static float4 projectCamera(float3 wp, float aspect, float4 camOrbit) {
    float3 vp = applyCameraOrbit(wp, camOrbit);
    float fov = 1.0f / tan(0.62f);
    float nearZ = 0.2f;
    float farZ = 40.0f;
    float x = vp.x * fov / aspect;
    float y = vp.y * fov;
    float z = (-vp.z * farZ - nearZ * farZ) / (farZ - nearZ);
    return float4(x, y, z, -vp.z);
}

static float4 projectLight(float3 wp, float3 lp) {
    float3 d = wp - lp;
    /* Orthographic directional shadow projection centered on scene (0, 0, -6.8) */
    float3 forward = normalize(float3(0.0f, 0.0f, -6.8f) - lp);
    float3 right = normalize(cross(forward, float3(0.0f, 1.0f, 0.0f)));
    float3 up = cross(right, forward);
    float lx = dot(d, right) / 5.5f;
    float ly = dot(d, up) / 6.5f;
    float lz = clamp((dot(d, forward) - 1.0f) / 14.0f, 0.0f, 1.0f);
    return float4(lx, ly, lz, 1.0f);
}

/* --- Pass 1: Shadow Map --- */
struct ShadowOut {
    float4 pos [[position]];
    float  depth;
};

vertex ShadowOut shadowVertex(uint vid [[vertex_id]], uint iid [[instance_id]],
                              constant FrameUniforms &u [[buffer(0)]]) {
    float3 wp, wn, alb;
    float2 mat;
    evalSurface(vid, iid, u, wp, wn, alb, mat);
    float4 lp = projectLight(wp, u.lightPos.xyz);
    ShadowOut o;
    o.pos = lp;
    o.depth = lp.z;
    return o;
}

fragment float shadowFragment(ShadowOut in [[stage_in]]) {
    return in.depth;
}

/* --- Pass 2: HDR PBR Main --- */
struct PbrOut {
    float4 pos [[position]];
    float3 worldPos;
    float3 normal;
    float3 albedo;
    float2 mat;
    float3 shadowCoord;
};

vertex PbrOut pbrVertex(uint vid [[vertex_id]], uint iid [[instance_id]],
                        constant FrameUniforms &u [[buffer(0)]]) {
    float3 wp, wn, alb;
    float2 mat;
    evalSurface(vid, iid, u, wp, wn, alb, mat);
    float4 lp = projectLight(wp, u.lightPos.xyz);
    PbrOut o;
    o.pos = projectCamera(wp, u.aspect, u.camOrbit);
    o.worldPos = wp;
    o.normal = wn;
    o.albedo = alb;
    o.mat = mat;
    o.shadowCoord = float3(lp.x * 0.5f + 0.5f, 0.5f - lp.y * 0.5f, lp.z);
    return o;
}

static float hash31(float3 p) {
    p = fract(p * 0.1031f);
    p += dot(p, p.yzx + 33.33f);
    return fract((p.x + p.y) * p.z);
}

static float noise3d(float3 x) {
    float3 i = floor(x);
    float3 f = fract(x);
    f = f * f * (3.0f - 2.0f * f);
    float n000 = hash31(i + float3(0,0,0));
    float n100 = hash31(i + float3(1,0,0));
    float n010 = hash31(i + float3(0,1,0));
    float n110 = hash31(i + float3(1,1,0));
    float n001 = hash31(i + float3(0,0,1));
    float n101 = hash31(i + float3(1,0,1));
    float n011 = hash31(i + float3(0,1,1));
    float n111 = hash31(i + float3(1,1,1));
    return mix(mix(mix(n000, n100, f.x), mix(n010, n110, f.x), f.y),
               mix(mix(n001, n101, f.x), mix(n011, n111, f.x), f.y), f.z);
}

static float fbm(float3 p, uint octaves) {
    float sum = 0.0f, amp = 0.5f;
    for (uint i = 0u; i < octaves; ++i) {
        sum += amp * noise3d(p);
        p = p * 2.03f + float3(1.7f, 9.2f, 4.3f);
        amp *= 0.5f;
    }
    return sum;
}

static float distGGX(float ndoth, float rough) {
    float a = rough * rough;
    float a2 = a * a;
    float d = ndoth * ndoth * (a2 - 1.0f) + 1.0f;
    return a2 / max(PI * d * d, 1e-5f);
}

static float geomSmith(float ndotv, float ndotl, float rough) {
    float r = rough + 1.0f;
    float k = (r * r) / 8.0f;
    return (ndotv / (ndotv * (1.0f - k) + k)) * (ndotl / (ndotl * (1.0f - k) + k));
}

static float3 fresnelSchlick(float ct, float3 f0) {
    return f0 + (1.0f - f0) * pow(clamp(1.0f - ct, 0.0f, 1.0f), 5.0f);
}

fragment float4 pbrFragment(PbrOut in [[stage_in]],
                            constant FrameUniforms &u [[buffer(0)]],
                            texture2d<float> shadowTex [[texture(0)]]) {
    constexpr sampler s(coord::normalized, address::clamp_to_edge, filter::linear);
    uint oct = clamp(u.complexity, 1u, 8u);
    float3 p = in.worldPos * 2.8f + float3(0.0f, 0.0f, u.time * 0.35f);
    float h0 = fbm(p, oct);
    float hx = fbm(p + float3(0.04f, 0.0f, 0.0f), oct);
    float hy = fbm(p + float3(0.0f, 0.04f, 0.0f), oct);
    float3 N = normalize(in.normal + float3(h0 - hx, h0 - hy, 0.0f) * 3.5f);
    float3 V = normalize(-in.worldPos);
    float ndotv = max(dot(N, V), 0.001f);

    float metallic = in.mat.x;
    float roughness = clamp(in.mat.y + 0.15f * (h0 - 0.5f), 0.06f, 0.95f);
    float3 albedo = in.albedo * (0.75f + 0.5f * h0);
    float3 F0 = mix(float3(0.04f), albedo, metallic);

    /* 3x3 PCF shadow visibility for primary directional light */
    float shadowVis = 1.0f;
    if (in.shadowCoord.x > 0.01f && in.shadowCoord.x < 0.99f &&
        in.shadowCoord.y > 0.01f && in.shadowCoord.y < 0.99f) {
        float texel = 1.0f / 2048.0f;
        float lit = 0.0f;
        for (int oy = -1; oy <= 1; ++oy) {
            for (int ox = -1; ox <= 1; ++ox) {
                float d = shadowTex.sample(s, in.shadowCoord.xy + float2(ox, oy) * texel).r;
                lit += (in.shadowCoord.z - 0.004f <= d) ? 1.0f : 0.25f;
            }
        }
        shadowVis = lit / 9.0f;
    }

    float3 lights[4] = {
        u.lightPos.xyz,
        float3(-4.5f * sin(u.time * 0.7f), -2.8f, -4.0f + 2.5f * cos(u.time * 0.7f)),
        float3( 2.8f * sin(u.time * 1.3f),  4.2f * cos(u.time * 0.5f), -5.0f),
        float3( 0.0f, -4.0f, -2.5f)
    };
    float3 lcolors[4] = {
        float3(38.0f, 30.0f, 22.0f),
        float3(16.0f, 24.0f, 40.0f),
        float3(38.0f, 14.0f, 28.0f),
        float3(18.0f, 34.0f, 22.0f)
    };

    float3 Lo = float3(0.0f);
    for (int i = 0; i < 4; ++i) {
        float3 Lv = lights[i] - in.worldPos;
        float d2 = max(dot(Lv, Lv), 0.25f);
        float3 L = Lv * rsqrt(d2);
        float3 H = normalize(V + L);
        float ndotl = max(dot(N, L), 0.0f);
        float ndoth = max(dot(N, H), 0.0f);
        float hdotv = max(dot(H, V), 0.0f);

        float D = distGGX(ndoth, roughness);
        float G = geomSmith(ndotv, ndotl, roughness);
        float3 F = fresnelSchlick(hdotv, F0);
        float3 spec = (D * G * F) / max(4.0f * ndotv * ndotl, 0.001f);
        float3 kD = (float3(1.0f) - F) * (1.0f - metallic);
        float vis = (i == 0) ? shadowVis : 1.0f;
        Lo += (kD * albedo / PI + spec) * (lcolors[i] / d2) * ndotl * vis;
    }

    float3 ambient = albedo * (0.09f + 0.07f * max(N.y, 0.0f));
    float3 rim = pow(1.0f - ndotv, 4.0f) * mix(float3(0.25f, 0.55f, 1.1f), albedo, metallic) * 0.9f;
    return float4(ambient + Lo + rim, 1.0f);
}

/* --- Pass 3: 65,536-Particle Physics Compute --- */
kernel void particleCompute(device float4 *pos [[buffer(0)]],
                            device float4 *vel [[buffer(1)]],
                            constant ParticlePush &pc [[buffer(2)]],
                            uint idx [[thread_position_in_grid]]) {
    if (idx >= pc.count) return;
    float4 p = pos[idx];
    float4 v = vel[idx];

    float3 a0 = float3( 2.2f * cos(pc.time * 0.7f),  1.5f * sin(pc.time * 0.5f), -6.8f);
    float3 a1 = float3(-2.2f * sin(pc.time * 0.6f), -1.5f * cos(pc.time * 0.8f), -6.8f);
    uint steps = max(pc.substeps, 1u);
    float h = pc.dt / float(steps);
    for (uint s = 0u; s < steps; ++s) {
        float3 d0 = a0 - p.xyz;
        float3 d1 = a1 - p.xyz;
        float r0 = rsqrt(dot(d0, d0) + 0.12f);
        float r1 = rsqrt(dot(d1, d1) + 0.12f);
        float3 f = d0 * (r0 * r0 * r0 * 2.2f) + d1 * (r1 * r1 * r1 * 1.9f);
        float3 swirl = float3(-(p.z + 6.8f), 0.4f * sin(p.x + pc.time), p.x) * 0.8f;
        v.xyz = (v.xyz + (f + swirl) * h) * 0.996f;
        p.xyz += v.xyz * h;
        float3 rel = p.xyz - float3(0.0f, 0.0f, -6.8f);
        if (dot(rel, rel) > 22.0f) {
            p.xyz = float3(0.0f, 0.0f, -6.8f) + rel * 0.2f;
            v.xyz *= 0.5f;
        }
    }
    v.w = dot(v.xyz, v.xyz);
    pos[idx] = p;
    vel[idx] = v;
}

/* --- Pass 2.5 (Interactive Visual): Additive 3D HDR Particle Sparks --- */
struct ParticleDrawOut {
    float4 pos [[position]];
    float2 uv;
    float3 color;
};

vertex ParticleDrawOut particleDrawVertex(uint vid [[vertex_id]], uint iid [[instance_id]],
                                          device const float4 *posBuf [[buffer(0)]],
                                          device const float4 *velBuf [[buffer(1)]],
                                          constant FrameUniforms &u [[buffer(2)]]) {
    float3 wp = posBuf[iid].xyz;
    float speed2 = velBuf[iid].w;
    float4 clip = projectCamera(wp, u.aspect, u.camOrbit);
    const float2 quad[6] = {
        float2(-1.0f, -1.0f), float2( 1.0f, -1.0f), float2( 1.0f,  1.0f),
        float2(-1.0f, -1.0f), float2( 1.0f,  1.0f), float2(-1.0f,  1.0f)
    };
    float2 q = quad[vid % 6u];
    float sz = 0.011f * clamp(0.75f + 0.15f * speed2, 0.75f, 1.9f);
    clip.x += q.x * sz * clip.w / max(u.aspect, 0.3f);
    clip.y += q.y * sz * clip.w;
    float heat = clamp(speed2 * 0.22f, 0.0f, 1.0f);
    float3 col = mix(float3(0.25f, 0.75f, 2.2f), float3(2.8f, 0.95f, 0.35f), heat);
    ParticleDrawOut o;
    o.pos = clip;
    o.uv = q;
    o.color = col;
    return o;
}

fragment float4 particleDrawFragment(ParticleDrawOut in [[stage_in]]) {
    float r2 = dot(in.uv, in.uv);
    if (r2 > 1.0f) discard_fragment();
    float glow = (1.0f - r2) * (1.0f - r2);
    return float4(in.color * glow * 0.65f, glow);
}

/* --- Pass 4: HDR Bloom + ACES Filmic ToneMap Composite --- */
struct QuadOut {
    float4 pos [[position]];
    float2 uv;
};

vertex QuadOut fullscreenVertex(uint vid [[vertex_id]]) {
    float2 verts[3] = { float2(-1.0f, -1.0f), float2(3.0f, -1.0f), float2(-1.0f, 3.0f) };
    QuadOut o;
    o.pos = float4(verts[vid], 0.0f, 1.0f);
    o.uv = float2(verts[vid].x * 0.5f + 0.5f, 0.5f - verts[vid].y * 0.5f);
    return o;
}

static float3 acesTonemap(float3 x) {
    return clamp((x * (2.51f * x + 0.03f)) / (x * (2.43f * x + 0.59f) + 0.14f), 0.0f, 1.0f);
}

fragment float4 tonemapBloomFragment(QuadOut in [[stage_in]],
                                     texture2d<float> hdrTex [[texture(0)]]) {
    constexpr sampler s(coord::normalized, address::clamp_to_edge, filter::linear);
    float2 texel = float2(1.0f / float(hdrTex.get_width()), 1.0f / float(hdrTex.get_height()));
    float3 center = hdrTex.sample(s, in.uv).rgb;

    /* 9-tap multi-radius HDR bloom kernel */
    float3 bloom = float3(0.0f);
    const float2 offs[8] = {
        float2(-2, -2), float2(0, -3), float2(2, -2), float2(-3, 0),
        float2( 3,  0), float2(-2, 2), float2(0,  3), float2( 2, 2)
    };
    for (int i = 0; i < 8; ++i) {
        float3 c = hdrTex.sample(s, in.uv + offs[i] * texel * 2.5f).rgb;
        float lum = dot(c, float3(0.2126f, 0.7152f, 0.0722f));
        bloom += c * max(lum - 0.85f, 0.0f);
    }
    bloom *= (0.125f * 0.45f);

    float3 mapped = acesTonemap(center + bloom);
    mapped = pow(mapped, float3(1.0f / 2.2f));
    return float4(mapped, 1.0f);
}
)MSL";

static uint64_t nowNs(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void readSysctl(const char *name, char *buf, size_t len) {
    buf[0] = 0;
    size_t sz = len - 1;
    if (sysctlbyname(name, buf, &sz, NULL, 0) == 0) {
        buf[sz < len ? sz : len - 1] = 0;
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    } else {
        snprintf(buf, len, "unavailable");
    }
}

static int cmpDouble(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

static int parseStatInt(const char *stats, const char *key, int fallback) {
    if (!stats || !key) return fallback;
    size_t klen = strlen(key);
    const char *p = stats;
    while ((p = strstr(p, key)) != NULL) {
        if ((p == stats || p[-1] == ' ') && p[klen] == '=') {
            return atoi(p + klen + 1);
        }
        p += klen;
    }
    return fallback;
}

@interface RedwoodBenchEngine : NSObject {
    id<MTLBuffer> _uniformBuf[2];
}
@property(nonatomic, strong) id<MTLDevice> device;
@property(nonatomic, strong) id<MTLCommandQueue> queue;
@property(nonatomic, strong) id<MTLRenderPipelineState> shadowPipe;
@property(nonatomic, strong) id<MTLRenderPipelineState> pbrPipe;
@property(nonatomic, strong) id<MTLRenderPipelineState> particleDrawPipe;
@property(nonatomic, strong) id<MTLRenderPipelineState> tonemapPipe;
@property(nonatomic, strong) id<MTLComputePipelineState> particlePipe;
@property(nonatomic, strong) id<MTLDepthStencilState> depthState;
@property(nonatomic, strong) id<MTLDepthStencilState> depthReadOnlyState;
@property(nonatomic, strong) id<MTLTexture> shadowColorTex;
@property(nonatomic, strong) id<MTLTexture> shadowDepthTex;
@property(nonatomic, strong) id<MTLTexture> hdrColorTex;
@property(nonatomic, strong) id<MTLTexture> hdrDepthTex;
@property(nonatomic, strong) id<MTLBuffer> posBuf;
@property(nonatomic, strong) id<MTLBuffer> velBuf;
@property(nonatomic, assign) uint32_t width;
@property(nonatomic, assign) uint32_t height;
@property(nonatomic, assign) uint32_t segU;
@property(nonatomic, assign) uint32_t segV;
@property(nonatomic, assign) uint32_t instances;
@property(nonatomic, assign) uint32_t complexity;
@property(nonatomic, assign) uint32_t particleCount;
@property(nonatomic, assign) uint32_t drawParticles;
@property(nonatomic, assign) float camYaw;
@property(nonatomic, assign) float camPitch;
@property(nonatomic, assign) float camZoom;
@property(nonatomic, assign) double compileMs;
- (BOOL)setupWithWidth:(uint32_t)w height:(uint32_t)h seg:(uint32_t)seg instances:(uint32_t)inst complexity:(uint32_t)comp;
- (BOOL)recreateHdrTargetsWidth:(uint32_t)w height:(uint32_t)h;
- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)frameIdx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable onComplete:(void (^)(void))onComplete;
- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)frameIdx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable;
@end

@implementation RedwoodBenchEngine

- (BOOL)setupWithWidth:(uint32_t)w height:(uint32_t)h seg:(uint32_t)seg instances:(uint32_t)inst complexity:(uint32_t)comp {
    self.width = w;
    self.height = h;
    self.segU = seg;
    self.segV = seg;
    self.instances = inst;
    self.complexity = comp;
    self.particleCount = 65536u;
    self.drawParticles = 0u;
    self.camYaw = 0.0f;
    self.camPitch = 0.0f;
    self.camZoom = 1.0f;

    self.device = MTLCreateSystemDefaultDevice();
    if (!self.device) {
        fprintf(stderr, "[metal_bench] MTLCreateSystemDefaultDevice() returned nil!\n");
        return NO;
    }
    printf("[metal_bench] device: %s\n", self.device.name.UTF8String);
    self.queue = [self.device newCommandQueue];
    if (!self.queue) return NO;

    uint64_t t0 = nowNs();
    NSError *err = nil;
    id<MTLLibrary> lib = [self.device newLibraryWithSource:kRedwoodBenchMSL options:nil error:&err];
    if (!lib) {
        fprintf(stderr, "[metal_bench] newLibraryWithSource failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }

    MTLDepthStencilDescriptor *dsd = [MTLDepthStencilDescriptor new];
    dsd.depthCompareFunction = MTLCompareFunctionLess;
    dsd.depthWriteEnabled = YES;
    self.depthState = [self.device newDepthStencilStateWithDescriptor:dsd];

    MTLDepthStencilDescriptor *dsdRo = [MTLDepthStencilDescriptor new];
    dsdRo.depthCompareFunction = MTLCompareFunctionLess;
    dsdRo.depthWriteEnabled = NO;
    self.depthReadOnlyState = [self.device newDepthStencilStateWithDescriptor:dsdRo];

    MTLRenderPipelineDescriptor *spd = [MTLRenderPipelineDescriptor new];
    spd.vertexFunction = [lib newFunctionWithName:@"shadowVertex"];
    spd.fragmentFunction = [lib newFunctionWithName:@"shadowFragment"];
    spd.colorAttachments[0].pixelFormat = MTLPixelFormatR32Float;
    spd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    self.shadowPipe = [self.device newRenderPipelineStateWithDescriptor:spd error:&err];
    if (!self.shadowPipe) {
        fprintf(stderr, "[metal_bench] shadowPipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }

    MTLRenderPipelineDescriptor *ppd = [MTLRenderPipelineDescriptor new];
    ppd.vertexFunction = [lib newFunctionWithName:@"pbrVertex"];
    ppd.fragmentFunction = [lib newFunctionWithName:@"pbrFragment"];
    ppd.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA16Float;
    ppd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    self.pbrPipe = [self.device newRenderPipelineStateWithDescriptor:ppd error:&err];
    if (!self.pbrPipe) {
        fprintf(stderr, "[metal_bench] pbrPipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }

    MTLRenderPipelineDescriptor *pdpd = [MTLRenderPipelineDescriptor new];
    pdpd.vertexFunction = [lib newFunctionWithName:@"particleDrawVertex"];
    pdpd.fragmentFunction = [lib newFunctionWithName:@"particleDrawFragment"];
    pdpd.colorAttachments[0].pixelFormat = MTLPixelFormatRGBA16Float;
    pdpd.colorAttachments[0].blendingEnabled = YES;
    pdpd.colorAttachments[0].rgbBlendOperation = MTLBlendOperationAdd;
    pdpd.colorAttachments[0].alphaBlendOperation = MTLBlendOperationAdd;
    pdpd.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorOne;
    pdpd.colorAttachments[0].destinationRGBBlendFactor = MTLBlendFactorOne;
    pdpd.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorOne;
    pdpd.colorAttachments[0].destinationAlphaBlendFactor = MTLBlendFactorOne;
    pdpd.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    self.particleDrawPipe = [self.device newRenderPipelineStateWithDescriptor:pdpd error:&err];
    if (!self.particleDrawPipe) {
        fprintf(stderr, "[metal_bench] particleDrawPipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }

    MTLRenderPipelineDescriptor *tpd = [MTLRenderPipelineDescriptor new];
    tpd.vertexFunction = [lib newFunctionWithName:@"fullscreenVertex"];
    tpd.fragmentFunction = [lib newFunctionWithName:@"tonemapBloomFragment"];
    tpd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    self.tonemapPipe = [self.device newRenderPipelineStateWithDescriptor:tpd error:&err];
    if (!self.tonemapPipe) {
        fprintf(stderr, "[metal_bench] tonemapPipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }

    id<MTLFunction> pfn = [lib newFunctionWithName:@"particleCompute"];
    self.particlePipe = [self.device newComputePipelineStateWithFunction:pfn error:&err];
    if (!self.particlePipe) {
        fprintf(stderr, "[metal_bench] particlePipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }
    self.compileMs = (double)(nowNs() - t0) / 1e6;

    // 2048x2048 Shadow Map (R32Float 16 MiB + Depth32Float 16 MiB)
    MTLTextureDescriptor *scDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR32Float width:2048 height:2048 mipmapped:NO];
    scDesc.storageMode = MTLStorageModePrivate;
    scDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    self.shadowColorTex = [self.device newTextureWithDescriptor:scDesc];

    MTLTextureDescriptor *sdDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:2048 height:2048 mipmapped:NO];
    sdDesc.storageMode = MTLStorageModePrivate;
    sdDesc.usage = MTLTextureUsageRenderTarget;
    self.shadowDepthTex = [self.device newTextureWithDescriptor:sdDesc];

    // Full-res HDR RGBA16Float (~25 MiB at 1216x2688) + Depth32Float (~12.5 MiB)
    MTLTextureDescriptor *hcDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA16Float width:w height:h mipmapped:NO];
    hcDesc.storageMode = MTLStorageModePrivate;
    hcDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    self.hdrColorTex = [self.device newTextureWithDescriptor:hcDesc];

    MTLTextureDescriptor *hdDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:w height:h mipmapped:NO];
    hdDesc.storageMode = MTLStorageModePrivate;
    hdDesc.usage = MTLTextureUsageRenderTarget;
    self.hdrDepthTex = [self.device newTextureWithDescriptor:hdDesc];

    if (!self.shadowColorTex || !self.shadowDepthTex || !self.hdrColorTex || !self.hdrDepthTex) {
        fprintf(stderr, "[metal_bench] texture allocation failed\n");
        return NO;
    }

    for (int i = 0; i < 2; i++) {
        _uniformBuf[i] = [self.device newBufferWithLength:256 options:MTLResourceStorageModeShared];
    }
    NSUInteger pBytes = (NSUInteger)self.particleCount * 16u;
    self.posBuf = [self.device newBufferWithLength:pBytes options:MTLResourceStorageModeShared];
    self.velBuf = [self.device newBufferWithLength:pBytes options:MTLResourceStorageModeShared];
    float *pp = (float *)self.posBuf.contents;
    float *vv = (float *)self.velBuf.contents;
    if (pp && vv) {
        for (uint32_t i = 0; i < self.particleCount; i++) {
            float a = (float)i * 0.001f;
            pp[i * 4 + 0] = sinf(a) * 2.0f;
            pp[i * 4 + 1] = cosf(a * 1.3f) * 2.0f;
            pp[i * 4 + 2] = -6.8f + sinf(a * 0.7f);
            pp[i * 4 + 3] = 1.0f;
            vv[i * 4 + 0] = vv[i * 4 + 1] = vv[i * 4 + 2] = vv[i * 4 + 3] = 0.0f;
        }
    }
    return YES;
}

- (BOOL)recreateHdrTargetsWidth:(uint32_t)w height:(uint32_t)h {
    MTLTextureDescriptor *hcDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA16Float width:w height:h mipmapped:NO];
    hcDesc.storageMode = MTLStorageModePrivate;
    hcDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    id<MTLTexture> hc = [self.device newTextureWithDescriptor:hcDesc];

    MTLTextureDescriptor *hdDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float width:w height:h mipmapped:NO];
    hdDesc.storageMode = MTLStorageModePrivate;
    hdDesc.usage = MTLTextureUsageRenderTarget;
    id<MTLTexture> hd = [self.device newTextureWithDescriptor:hdDesc];
    if (!hc || !hd) return NO;
    self.hdrColorTex = hc;
    self.hdrDepthTex = hd;
    self.width = w;
    self.height = h;
    return YES;
}

- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)frameIdx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable {
    return [self encodeFrameIndex:frameIdx time:t outputTexture:outTex drawable:drawable onComplete:nil];
}

- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)frameIdx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable onComplete:(void (^)(void))onComplete {
    uint32_t slot = frameIdx & 1u;
    FrameUniforms *u = (FrameUniforms *)_uniformBuf[slot].contents;
    u->time = t;
    u->aspect = (float)self.width / (float)self.height;
    u->segU = self.segU;
    u->segV = self.segV;
    u->instances = self.instances;
    u->complexity = self.complexity;
    u->lightPos[0] = 4.5f * cosf(t * 0.9f);
    u->lightPos[1] = 3.5f;
    u->lightPos[2] = -2.0f + 1.8f * sinf(t * 0.9f);
    u->lightPos[3] = 1.0f;
    u->lightDir[0] = 0.0f; u->lightDir[1] = 0.0f; u->lightDir[2] = -1.0f; u->lightDir[3] = 0.0f;
    u->camOrbit[0] = self.camYaw;
    u->camOrbit[1] = self.camPitch;
    u->camOrbit[2] = self.camZoom;
    u->camOrbit[3] = 0.0f;

    NSUInteger vertsPerInst = (NSUInteger)self.segU * self.segV * 6u;
    id<MTLCommandBuffer> cb = [self.queue commandBuffer];

    // Pass 1: 2048x2048 Shadow Map
    MTLRenderPassDescriptor *srp = [MTLRenderPassDescriptor renderPassDescriptor];
    srp.colorAttachments[0].texture = self.shadowColorTex;
    srp.colorAttachments[0].loadAction = MTLLoadActionClear;
    srp.colorAttachments[0].storeAction = MTLStoreActionStore;
    srp.colorAttachments[0].clearColor = MTLClearColorMake(1.0, 1.0, 1.0, 1.0);
    srp.depthAttachment.texture = self.shadowDepthTex;
    srp.depthAttachment.loadAction = MTLLoadActionClear;
    srp.depthAttachment.storeAction = MTLStoreActionDontCare;
    srp.depthAttachment.clearDepth = 1.0;
    id<MTLRenderCommandEncoder> sEnc = [cb renderCommandEncoderWithDescriptor:srp];
    [sEnc setRenderPipelineState:self.shadowPipe];
    [sEnc setDepthStencilState:self.depthState];
    [sEnc setVertexBuffer:_uniformBuf[slot] offset:0 atIndex:0];
    [sEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:vertsPerInst instanceCount:self.instances];
    [sEnc endEncoding];

    // Pass 2: Full-res HDR RGBA16Float GGX PBR + 3x3 PCF Shadow
    MTLRenderPassDescriptor *prp = [MTLRenderPassDescriptor renderPassDescriptor];
    prp.colorAttachments[0].texture = self.hdrColorTex;
    prp.colorAttachments[0].loadAction = MTLLoadActionClear;
    prp.colorAttachments[0].storeAction = MTLStoreActionStore;
    prp.colorAttachments[0].clearColor = MTLClearColorMake(0.015, 0.025, 0.045, 1.0);
    prp.depthAttachment.texture = self.hdrDepthTex;
    prp.depthAttachment.loadAction = MTLLoadActionClear;
    prp.depthAttachment.storeAction = MTLStoreActionDontCare;
    prp.depthAttachment.clearDepth = 1.0;
    id<MTLRenderCommandEncoder> pEnc = [cb renderCommandEncoderWithDescriptor:prp];
    [pEnc setRenderPipelineState:self.pbrPipe];
    [pEnc setDepthStencilState:self.depthState];
    [pEnc setVertexBuffer:_uniformBuf[slot] offset:0 atIndex:0];
    [pEnc setFragmentBuffer:_uniformBuf[slot] offset:0 atIndex:0];
    [pEnc setFragmentTexture:self.shadowColorTex atIndex:0];
    [pEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:vertsPerInst instanceCount:self.instances];
    if (self.drawParticles > 0u && self.particleDrawPipe) {
        uint32_t np = self.drawParticles > self.particleCount ? self.particleCount : self.drawParticles;
        [pEnc setRenderPipelineState:self.particleDrawPipe];
        [pEnc setDepthStencilState:self.depthReadOnlyState];
        [pEnc setVertexBuffer:self.posBuf offset:0 atIndex:0];
        [pEnc setVertexBuffer:self.velBuf offset:0 atIndex:1];
        [pEnc setVertexBuffer:_uniformBuf[slot] offset:0 atIndex:2];
        [pEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:6 instanceCount:np];
    }
    [pEnc endEncoding];

    // Pass 3: 65,536-Particle Physics Compute
    id<MTLComputeCommandEncoder> cEnc = [cb computeCommandEncoder];
    [cEnc setComputePipelineState:self.particlePipe];
    [cEnc setBuffer:self.posBuf offset:0 atIndex:0];
    [cEnc setBuffer:self.velBuf offset:0 atIndex:1];
    ParticlePush pp = { 0.016f, t, self.particleCount, 4u };
    [cEnc setBytes:&pp length:sizeof(pp) atIndex:2];
    [cEnc dispatchThreadgroups:MTLSizeMake(self.particleCount / 128u, 1, 1)
         threadsPerThreadgroup:MTLSizeMake(128, 1, 1)];
    [cEnc endEncoding];

    // Pass 4: HDR Bloom + ACES ToneMap Composite
    MTLRenderPassDescriptor *trp = [MTLRenderPassDescriptor renderPassDescriptor];
    trp.colorAttachments[0].texture = outTex;
    trp.colorAttachments[0].loadAction = MTLLoadActionDontCare;
    trp.colorAttachments[0].storeAction = MTLStoreActionStore;
    id<MTLRenderCommandEncoder> tEnc = [cb renderCommandEncoderWithDescriptor:trp];
    [tEnc setRenderPipelineState:self.tonemapPipe];
    [tEnc setFragmentTexture:self.hdrColorTex atIndex:0];
    [tEnc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [tEnc endEncoding];

    if (drawable) {
        [cb presentDrawable:drawable];
    }
    if (onComplete) {
        [cb addCompletedHandler:^(id<MTLCommandBuffer> _Nonnull buf) {
            (void)buf;
            onComplete();
        }];
    }
    [cb commit];
    return cb;
}

@end

/* --- Headless CLI Benchmark Mode --- */
static int runHeadless(uint32_t w, uint32_t h, uint32_t frames, uint32_t seg, uint32_t instances, uint32_t complexity, bool dynamicRt, bool jsonOut) {
    char gpuBefore[256], fanBefore[256], gpuAfter[256], fanAfter[256];
    readSysctl("hw.nx789j_gpu_stats", gpuBefore, sizeof(gpuBefore));
    readSysctl("hw.nx789j_fan_stats", fanBefore, sizeof(fanBefore));
    printf("[metal_bench] telemetry_before: gpu=[%s] fan=[%s]\n", gpuBefore, fanBefore);

    RedwoodBenchEngine *eng = [RedwoodBenchEngine new];
    if (![eng setupWithWidth:w height:h seg:seg instances:instances complexity:complexity])
        return 1;

    MTLTextureDescriptor *outDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:w height:h mipmapped:NO];
    outDesc.storageMode = MTLStorageModeShared;
    outDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    id<MTLTexture> outTex = [eng.device newTextureWithDescriptor:outDesc];
    if (!outTex) {
        fprintf(stderr, "[metal_bench] failed to create headless output texture\n");
        return 1;
    }

    const uint32_t warmup = 6;
    const uint32_t total = warmup + frames;
    double *ms = (double *)calloc(frames, sizeof(double));
    id<MTLCommandBuffer> inflight[2] = { nil, nil };
    uint64_t benchStart = 0;
    const uint32_t drsScales[3] = { 100u, 85u, 70u };

    for (uint32_t f = 0; f < total; f++) {
        @autoreleasepool {
            uint32_t slot = f & 1u;
            uint64_t t0 = nowNs();
            if (f == warmup) benchStart = t0;
            if (inflight[slot]) {
                [inflight[slot] waitUntilCompleted];
                inflight[slot] = nil;
            }
            if (dynamicRt && (f % 3u == 0u)) {
                /* Simulate dynamic resolution scaling (DRS) transient >8 MiB RT reallocation
                 * to exercise M3 16 MiB pooled device-local blocks vs legacy 4 MiB slabs. */
                uint32_t sc = drsScales[(f / 3u) % 3u];
                uint32_t dw = ((w * sc / 100u) + 15u) & ~15u;
                uint32_t dh = ((h * sc / 100u) + 15u) & ~15u;
                if (![eng recreateHdrTargetsWidth:dw height:dh]) {
                    fprintf(stderr, "[metal_bench] dynamic-rt recreate failed %ux%u\n", dw, dh);
                    free(ms);
                    return 1;
                }
            }
            inflight[slot] = [eng encodeFrameIndex:f time:(float)f * 0.01667f outputTexture:outTex drawable:nil];
            uint64_t t1 = nowNs();
            if (f >= warmup) ms[f - warmup] = (double)(t1 - t0) / 1e6;
        }
    }
    for (int i = 0; i < 2; i++) {
        if (inflight[i]) [inflight[i] waitUntilCompleted];
    }
    uint64_t benchEnd = nowNs();

    // Sample center 32x32 pixels to confirm valid non-black rendering
    uint32_t px[1024] = {0};
    [outTex getBytes:px bytesPerRow:32 * 4 fromRegion:MTLRegionMake2D(w / 2 - 16, h / 2 - 16, 32, 32) mipmapLevel:0];
    uint32_t litPx = 0;
    for (int i = 0; i < 1024; i++) {
        if ((px[i] & 0x00ffffffu) > 0x00101010u) litPx++;
    }

    double wallS = (double)(benchEnd - benchStart) / 1e9;
    double fps = (double)frames / wallS;
    uint64_t trisPerFrame = (uint64_t)seg * seg * 2ull * instances * 2ull; // shadow + main pass
    double mtriS = ((double)trisPerFrame * fps) / 1e6;

    double sum = 0.0;
    for (uint32_t i = 0; i < frames; i++) sum += ms[i];
    qsort(ms, frames, sizeof(double), cmpDouble);
    double avg = sum / (double)frames;
    double p50 = ms[(uint32_t)((double)(frames - 1) * 0.50)];
    double p95 = ms[(uint32_t)((double)(frames - 1) * 0.95)];
    double p99 = ms[(uint32_t)((double)(frames - 1) * 0.99)];
    const char *suiteName = dynamicRt ? "metal_4pass_dynamic_rt" : "metal_4pass_pbr";

    printf("[metal_bench:%s] %ux%u tris/f=%llu comp=%u compile=%.1fms | FPS=%.2f (%.2f MTri/s) | frame avg=%.2f p50=%.2f p95=%.2f p99=%.2f max=%.2f ms | center_lit_px=%u/1024\n",
           suiteName, w, h, (unsigned long long)trisPerFrame, complexity, eng.compileMs,
           fps, mtriS, avg, p50, p95, p99, ms[frames - 1], litPx);
    if (jsonOut) {
        printf("JSON_RESULT:{\"suite\":\"%s\",\"w\":%u,\"h\":%u,\"tris_per_frame\":%llu,\"compile_ms\":%.2f,\"fps\":%.3f,\"avg_ms\":%.3f,\"p50_ms\":%.3f,\"p95_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f,\"lit_px\":%u}\n",
               suiteName, w, h, (unsigned long long)trisPerFrame, eng.compileMs, fps, avg, p50, p95, p99, ms[frames - 1], litPx);
    }

    readSysctl("hw.nx789j_gpu_stats", gpuAfter, sizeof(gpuAfter));
    readSysctl("hw.nx789j_fan_stats", fanAfter, sizeof(fanAfter));
    printf("[metal_bench] telemetry_after:  gpu=[%s] fan=[%s]\n", gpuAfter, fanAfter);
    free(ms);
    return 0;
}

/* --- Sustained Thermal / Throttling Stress CLI Mode (--sustained <sec>) --- */
static int runSustained(uint32_t w, uint32_t h, uint32_t durationSec, uint32_t intervalSec,
                        uint32_t seg, uint32_t instances, uint32_t complexity,
                        bool dynamicRt, uint32_t drawParticles, bool jsonOut) {
    if (durationSec < 5u) durationSec = 5u;
    if (intervalSec < 1u) intervalSec = 1u;
    if (intervalSec > durationSec) intervalSec = durationSec;

    char gpuBefore[256], fanBefore[256];
    readSysctl("hw.nx789j_gpu_stats", gpuBefore, sizeof(gpuBefore));
    readSysctl("hw.nx789j_fan_stats", fanBefore, sizeof(fanBefore));
    printf("[metal_bench:sustained] start duration=%us interval=%us %ux%u seg=%u comp=%u drs=%d particles=%u\n",
           durationSec, intervalSec, w, h, seg, complexity, dynamicRt ? 1 : 0, drawParticles);
    printf("[metal_bench:sustained] telemetry_before: gpu=[%s] fan=[%s]\n", gpuBefore, fanBefore);

    RedwoodBenchEngine *eng = [RedwoodBenchEngine new];
    if (![eng setupWithWidth:w height:h seg:seg instances:instances complexity:complexity])
        return 1;
    eng.drawParticles = drawParticles;

    MTLTextureDescriptor *outDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:w height:h mipmapped:NO];
    outDesc.storageMode = MTLStorageModeShared;
    outDesc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    id<MTLTexture> outTex = [eng.device newTextureWithDescriptor:outDesc];
    if (!outTex) return 1;

    id<MTLCommandBuffer> inflight[2] = { nil, nil };
    const uint32_t drsScales[3] = { 100u, 85u, 70u };
    // Short warmup (6 frames)
    for (uint32_t f = 0; f < 6u; f++) {
        @autoreleasepool {
            uint32_t slot = f & 1u;
            if (inflight[slot]) { [inflight[slot] waitUntilCompleted]; inflight[slot] = nil; }
            inflight[slot] = [eng encodeFrameIndex:f time:(float)f * 0.01667f outputTexture:outTex drawable:nil];
        }
    }
    for (int i = 0; i < 2; i++) {
        if (inflight[i]) { [inflight[i] waitUntilCompleted]; inflight[i] = nil; }
    }

    uint64_t tStart = nowNs();
    uint64_t tEndTarget = tStart + (uint64_t)durationSec * 1000000000ull;
    uint64_t bucketStart = tStart;
    uint64_t nextBucket = tStart + (uint64_t)intervalSec * 1000000000ull;

    const uint32_t maxBucketFrames = 4096u;
    double *bucketMs = (double *)calloc(maxBucketFrames, sizeof(double));
    uint32_t bCount = 0;
    uint64_t totalFrames = 0;
    uint32_t fIdx = 0;

    double initialFps = 0.0, finalFps = 0.0;
    int peakSocDc = 0, peakBattC = 0, minGpuMhz = 99999, maxGpuMhz = 0;

    while (nowNs() < tEndTarget) {
        @autoreleasepool {
            uint32_t slot = fIdx & 1u;
            uint64_t ft0 = nowNs();
            if (inflight[slot]) { [inflight[slot] waitUntilCompleted]; inflight[slot] = nil; }
            if (dynamicRt && (fIdx % 3u == 0u)) {
                uint32_t sc = drsScales[(fIdx / 3u) % 3u];
                uint32_t dw = ((w * sc / 100u) + 15u) & ~15u;
                uint32_t dh = ((h * sc / 100u) + 15u) & ~15u;
                [eng recreateHdrTargetsWidth:dw height:dh];
            }
            inflight[slot] = [eng encodeFrameIndex:fIdx time:(float)fIdx * 0.01667f outputTexture:outTex drawable:nil];
            uint64_t ft1 = nowNs();
            if (bCount < maxBucketFrames) bucketMs[bCount++] = (double)(ft1 - ft0) / 1e6;
            fIdx++;
            totalFrames++;

            if (ft1 >= nextBucket || ft1 >= tEndTarget) {
                double wallS = (double)(ft1 - bucketStart) / 1e9;
                double bFps = wallS > 0.01 ? (double)bCount / wallS : 0.0;
                double sum = 0.0;
                for (uint32_t i = 0; i < bCount; i++) sum += bucketMs[i];
                double avg = bCount ? sum / (double)bCount : 0.0;
                if (bCount > 1) qsort(bucketMs, bCount, sizeof(double), cmpDouble);
                double p99 = bCount ? bucketMs[(uint32_t)((double)(bCount - 1) * 0.99)] : 0.0;

                char gs[256], fs[256];
                readSysctl("hw.nx789j_gpu_stats", gs, sizeof(gs));
                readSysctl("hw.nx789j_fan_stats", fs, sizeof(fs));
                int curMhz = parseStatInt(gs, "cur_mhz", 0);
                int socDc = parseStatInt(fs, "soc_dc", 0);
                int battC = parseStatInt(fs, "batt_c", 0);
                int rpm = parseStatInt(fs, "rpm", 0);
                if (socDc > peakSocDc) peakSocDc = socDc;
                if (battC > peakBattC) peakBattC = battC;
                if (curMhz > 0 && curMhz < minGpuMhz) minGpuMhz = curMhz;
                if (curMhz > maxGpuMhz) maxGpuMhz = curMhz;
                if (initialFps <= 0.0) initialFps = bFps;
                finalFps = bFps;

                uint32_t elapsed = (uint32_t)((ft1 - tStart + 500000000ull) / 1000000000ull);
                printf("[metal_bench:sustained t=%3us] FPS=%6.2f avg=%5.2f p99=%5.2f ms | GPU=%4d MHz | SoC=%4.1fC | Batt=%2dC | Fan=%d RPM\n",
                       elapsed, bFps, avg, p99, curMhz, (double)socDc / 10.0, battC, rpm);
                if (jsonOut) {
                    printf("JSON_BUCKET:{\"sec\":%u,\"frames\":%u,\"fps\":%.3f,\"avg_ms\":%.3f,\"p99_ms\":%.3f,\"gpu_mhz\":%d,\"soc_c\":%.1f,\"batt_c\":%d,\"fan_rpm\":%d}\n",
                           elapsed, bCount, bFps, avg, p99, curMhz, (double)socDc / 10.0, battC, rpm);
                }
                fflush(stdout);
                bCount = 0;
                bucketStart = ft1;
                nextBucket = ft1 + (uint64_t)intervalSec * 1000000000ull;
            }
        }
    }
    for (int i = 0; i < 2; i++) {
        if (inflight[i]) [inflight[i] waitUntilCompleted];
    }
    double totalWall = (double)(nowNs() - tStart) / 1e9;
    double avgFps = totalWall > 0.01 ? (double)totalFrames / totalWall : 0.0;
    double stab = initialFps > 0.01 ? (finalFps / initialFps) * 100.0 : 100.0;
    if (minGpuMhz == 99999) minGpuMhz = 0;

    printf("[metal_bench:sustained] DONE %.1fs frames=%llu avg_fps=%.2f init=%.2f final=%.2f stability=%.1f%% peak_soc=%.1fC peak_batt=%dC gpu_mhz=%d..%d\n",
           totalWall, (unsigned long long)totalFrames, avgFps, initialFps, finalFps, stab,
           (double)peakSocDc / 10.0, peakBattC, minGpuMhz, maxGpuMhz);
    if (jsonOut) {
        printf("JSON_SUSTAINED:{\"duration_s\":%.2f,\"total_frames\":%llu,\"avg_fps\":%.3f,\"initial_fps\":%.3f,\"final_fps\":%.3f,\"stability_pct\":%.2f,\"peak_soc_c\":%.1f,\"peak_batt_c\":%d,\"min_gpu_mhz\":%d,\"max_gpu_mhz\":%d}\n",
               totalWall, (unsigned long long)totalFrames, avgFps, initialFps, finalFps, stab,
               (double)peakSocDc / 10.0, peakBattC, minGpuMhz, maxGpuMhz);
    }
    free(bucketMs);
    return 0;
}

/* --- Interactive Full-Screen UIKit + CAMetalLayer 120Hz/144Hz Mode --- */
@interface RedwoodBenchViewController : UIViewController {
    double _frameMsRing[120];
    uint32_t _ringCount;
    uint32_t _ringPos;
    dispatch_semaphore_t _inflightSem;
}
@property(nonatomic, strong) CAMetalLayer *metalLayer;
@property(nonatomic, strong) RedwoodBenchEngine *engine;
@property(nonatomic, strong) CADisplayLink *displayLink;
@property(nonatomic, strong) UILabel *hudLabel;
@property(nonatomic, strong) UISegmentedControl *presetControl;
@property(nonatomic, strong) UIButton *hzButton;
@property(nonatomic, assign) uint32_t baseWidth;
@property(nonatomic, assign) uint32_t baseHeight;
@property(nonatomic, assign) uint32_t frameIdx;
@property(nonatomic, assign) uint64_t lastHudNs;
@property(nonatomic, assign) uint64_t lastTickNs;
@property(nonatomic, assign) uint32_t framesInWindow;
@property(nonatomic, assign) BOOL drsEnabled;
@property(nonatomic, assign) BOOL highHzMode;
@property(nonatomic, assign) float pinchStartZoom;
@end

@implementation RedwoodBenchViewController
- (BOOL)prefersStatusBarHidden { return YES; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];
    _inflightSem = dispatch_semaphore_create(2);
    self.highHzMode = YES;
    self.drsEnabled = NO;

    CGFloat scale = [UIScreen mainScreen].nativeScale;
    CGSize sz = self.view.bounds.size;
    uint32_t w = (uint32_t)(sz.width * scale);
    uint32_t h = (uint32_t)(sz.height * scale);
    if (w < 320) w = 1216;
    if (h < 320) h = 2688;
    self.baseWidth = w;
    self.baseHeight = h;

    self.engine = [RedwoodBenchEngine new];
    if (![self.engine setupWithWidth:w height:h seg:48 instances:16 complexity:4]) return;
    self.engine.drawParticles = 16384u;

    self.metalLayer = [CAMetalLayer layer];
    self.metalLayer.device = self.engine.device;
    self.metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    self.metalLayer.framebufferOnly = YES;
    self.metalLayer.maximumDrawableCount = 3;
    self.metalLayer.frame = self.view.bounds;
    self.metalLayer.contentsScale = scale;
    self.metalLayer.drawableSize = CGSizeMake(w, h);
    [self.view.layer addSublayer:self.metalLayer];

    // Touch controls: 1-finger orbit, 2-finger zoom, double-tap reset camera
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [self.view addGestureRecognizer:pan];
    UIPinchGestureRecognizer *pinch = [[UIPinchGestureRecognizer alloc] initWithTarget:self action:@selector(onPinch:)];
    [self.view addGestureRecognizer:pinch];
    UITapGestureRecognizer *dtap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onDoubleTap:)];
    dtap.numberOfTapsRequired = 2;
    [self.view addGestureRecognizer:dtap];

    // Top live telemetry HUD
    self.hudLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 48, sz.width - 24, 72)];
    self.hudLabel.numberOfLines = 3;
    self.hudLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
    self.hudLabel.textColor = [UIColor colorWithRed:0.25 green:1.0 blue:0.50 alpha:1.0];
    self.hudLabel.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.68];
    self.hudLabel.layer.cornerRadius = 10.0;
    self.hudLabel.clipsToBounds = YES;
    self.hudLabel.textAlignment = NSTextAlignmentCenter;
    self.hudLabel.text = @"Redwood3DBench 4-Pass PBR + 16K HDR Particles\nInitializing Adreno 830 Metal Pipeline...";
    [self.view addSubview:self.hudLabel];

    // Bottom quality & stress preset selector bar
    CGFloat barY = sz.height - 86.0;
    self.presetControl = [[UISegmentedControl alloc] initWithItems:@[@"T1 High", @"T2 AAA", @"T3 409K", @"DRS"]];
    self.presetControl.frame = CGRectMake(12, barY, sz.width - 108, 38);
    self.presetControl.selectedSegmentIndex = 0;
    self.presetControl.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.78];
    self.presetControl.selectedSegmentTintColor = [UIColor colorWithRed:0.12 green:0.65 blue:0.35 alpha:0.95];
    [self.presetControl setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor],
                                                 NSFontAttributeName: [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold]}
                                      forState:UIControlStateNormal];
    [self.presetControl addTarget:self action:@selector(onPresetChanged:) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.presetControl];

    self.hzButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.hzButton.frame = CGRectMake(sz.width - 88, barY, 76, 38);
    self.hzButton.backgroundColor = [UIColor colorWithRed:0.15 green:0.42 blue:0.85 alpha:0.88];
    self.hzButton.layer.cornerRadius = 8.0;
    self.hzButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
    [self.hzButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.hzButton setTitle:@"144Hz" forState:UIControlStateNormal];
    [self.hzButton addTarget:self action:@selector(onToggleHz:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.hzButton];

    self.lastHudNs = nowNs();
    self.lastTickNs = self.lastHudNs;
    self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onTick:)];
    [self applyFrameRateRange];
    [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
}

- (void)applyFrameRateRange {
    if (@available(iOS 15.0, *)) {
        if (self.highHzMode) {
            self.displayLink.preferredFrameRateRange = CAFrameRateRangeMake(60, 144, 144);
        } else {
            self.displayLink.preferredFrameRateRange = CAFrameRateRangeMake(60, 60, 60);
        }
    }
}

- (void)onPresetChanged:(UISegmentedControl *)sender {
    NSInteger idx = sender.selectedSegmentIndex;
    self.drsEnabled = NO;
    if (idx == 0) {
        self.engine.segU = 48; self.engine.segV = 48; self.engine.complexity = 4; self.engine.drawParticles = 16384u;
    } else if (idx == 1) {
        self.engine.segU = 64; self.engine.segV = 64; self.engine.complexity = 6; self.engine.drawParticles = 24576u;
    } else if (idx == 2) {
        self.engine.segU = 80; self.engine.segV = 80; self.engine.complexity = 8; self.engine.drawParticles = 32768u;
    } else {
        self.engine.segU = 48; self.engine.segV = 48; self.engine.complexity = 4; self.engine.drawParticles = 16384u;
        self.drsEnabled = YES;
    }
    if (!self.drsEnabled && (self.engine.width != self.baseWidth || self.engine.height != self.baseHeight)) {
        [self.engine recreateHdrTargetsWidth:self.baseWidth height:self.baseHeight];
    }
}

- (void)onToggleHz:(UIButton *)sender {
    self.highHzMode = !self.highHzMode;
    [sender setTitle:(self.highHzMode ? @"144Hz" : @"60Hz") forState:UIControlStateNormal];
    [self applyFrameRateRange];
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    CGPoint d = [g translationInView:self.view];
    [g setTranslation:CGPointZero inView:self.view];
    self.engine.camYaw += (float)d.x * 0.008f;
    float np = self.engine.camPitch + (float)d.y * 0.008f;
    if (np > 1.25f) np = 1.25f;
    if (np < -1.25f) np = -1.25f;
    self.engine.camPitch = np;
}

- (void)onPinch:(UIPinchGestureRecognizer *)g {
    if (g.state == UIGestureRecognizerStateBegan) self.pinchStartZoom = self.engine.camZoom;
    float z = self.pinchStartZoom * (float)g.scale;
    if (z < 0.55f) z = 0.55f;
    if (z > 2.20f) z = 2.20f;
    self.engine.camZoom = z;
}

- (void)onDoubleTap:(UITapGestureRecognizer *)g {
    self.engine.camYaw = 0.0f;
    self.engine.camPitch = 0.0f;
    self.engine.camZoom = 1.0f;
}

- (void)onTick:(CADisplayLink *)link {
    @autoreleasepool {
        if (dispatch_semaphore_wait(_inflightSem, dispatch_time(DISPATCH_TIME_NOW, 16000000ll)) != 0) return;
        id<CAMetalDrawable> drawable = [self.metalLayer nextDrawable];
        if (!drawable) {
            dispatch_semaphore_signal(_inflightSem);
            return;
        }
        uint64_t now = nowNs();
        double dtMs = (double)(now - self.lastTickNs) / 1e6;
        self.lastTickNs = now;
        if (dtMs > 0.1 && dtMs < 500.0) {
            _frameMsRing[_ringPos] = dtMs;
            _ringPos = (_ringPos + 1u) % 120u;
            if (_ringCount < 120u) _ringCount++;
        }

        if (self.drsEnabled && (self.frameIdx % 3u == 0u)) {
            static const uint32_t drsScales[3] = { 100u, 85u, 70u };
            uint32_t sc = drsScales[(self.frameIdx / 3u) % 3u];
            uint32_t dw = ((self.baseWidth * sc / 100u) + 15u) & ~15u;
            uint32_t dh = ((self.baseHeight * sc / 100u) + 15u) & ~15u;
            [self.engine recreateHdrTargetsWidth:dw height:dh];
        }

        float t = (float)self.frameIdx * 0.011f;
        dispatch_semaphore_t sem = _inflightSem;
        (void)[self.engine encodeFrameIndex:self.frameIdx++ time:t outputTexture:drawable.texture drawable:drawable onComplete:^{
            dispatch_semaphore_signal(sem);
        }];

        self.framesInWindow++;
        if (now - self.lastHudNs >= 500000000ull) {
            double fps = (double)self.framesInWindow / ((double)(now - self.lastHudNs) / 1e9);
            double sorted[120];
            uint32_t n = _ringCount;
            double sum = 0.0;
            for (uint32_t i = 0; i < n; i++) { sorted[i] = _frameMsRing[i]; sum += sorted[i]; }
            if (n > 1) qsort(sorted, n, sizeof(double), cmpDouble);
            double avgMs = n ? sum / (double)n : 0.0;
            double p99Ms = n ? sorted[(uint32_t)((double)(n - 1) * 0.99)] : 0.0;

            char gstats[256], fstats[256];
            readSysctl("hw.nx789j_gpu_stats", gstats, sizeof(gstats));
            readSysctl("hw.nx789j_fan_stats", fstats, sizeof(fstats));
            int curMhz = parseStatInt(gstats, "cur_mhz", 0);
            int busKbps = parseStatInt(gstats, "bus_kbps", 0);
            int socDc = parseStatInt(fstats, "soc_dc", 0);
            int battC = parseStatInt(fstats, "batt_c", 0);
            int rpm = parseStatInt(fstats, "rpm", 0);
            unsigned long long tris = (unsigned long long)self.engine.segU * self.engine.segV * 2ull * self.engine.instances * 2ull;

            self.hudLabel.text = [NSString stringWithFormat:
                @"%.1f FPS | avg %.1f / p99 %.1f ms | %ux%u\nGPU %d MHz (%.1f GB/s) | SoC %.1fC | Batt %dC | Fan %d\n%lluK tris + %uK HDR sparks | Drag Orbit · Pinch Zoom",
                fps, avgMs, p99Ms, self.engine.width, self.engine.height,
                curMhz, (double)busKbps / 1000000.0, (double)socDc / 10.0, battC, rpm,
                tris / 1000ull, self.engine.drawParticles / 1000u];
            self.framesInWindow = 0;
            self.lastHudNs = now;
        }
    }
}
@end

@interface RedwoodBenchAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation RedwoodBenchAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.rootViewController = [RedwoodBenchViewController new];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    bool headless = false, dynamicRt = false, jsonOut = false;
    uint32_t w = 1216, h = 2688, frames = 60, seg = 48, instances = 16, complexity = 4;
    uint32_t sustainedSec = 0, intervalSec = 10, drawParticles = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--headless")) headless = true;
        else if (!strcmp(argv[i], "--dynamic-rt")) dynamicRt = true;
        else if (!strcmp(argv[i], "--json")) jsonOut = true;
        else if (!strcmp(argv[i], "--width") && i + 1 < argc) w = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--height") && i + 1 < argc) h = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--frames") && i + 1 < argc) frames = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seg") && i + 1 < argc) seg = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--instances") && i + 1 < argc) instances = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--complexity") && i + 1 < argc) complexity = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sustained") && i + 1 < argc) { sustainedSec = (uint32_t)atoi(argv[++i]); headless = true; }
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc) intervalSec = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--particles") && i + 1 < argc) drawParticles = (uint32_t)atoi(argv[++i]);
    }
    @autoreleasepool {
        if (sustainedSec > 0u) {
            return runSustained(w, h, sustainedSec, intervalSec, seg, instances, complexity, dynamicRt, drawParticles, jsonOut);
        }
        if (headless) {
            return runHeadless(w, h, frames, seg, instances, complexity, dynamicRt, jsonOut);
        }
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([RedwoodBenchAppDelegate class]));
    }
}
