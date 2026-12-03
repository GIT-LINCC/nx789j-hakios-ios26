// SPDX-License-Identifier: MIT
// redwood_sky3d.mm - Interactive 120Hz/144Hz Volumetric Clouds + Alpine Terrain + Dynamic Ocean
// Flight Showcase & Heavy Fragment Raymarch GPU Stress App for NX789J (SM8750 / Adreno 830 / iOS 26).
//
// Exercises Adreno 830 ALU throughput, dynamic raymarch divergence, ir3 register file pressure,
// 3D volumetric FBM scattering, Fresnel ocean reflections, and sustained thermal stability.
//
// CLI modes:
//   --headless [--quality 1..3] [--width W] [--height H] [--frames N] [--json]
//   --sustained <sec> [--interval <sec>] [--quality 1..3] [--json]
// UIKit mode (no --headless):
//   Full-screen 120Hz/144Hz touch flight (drag left=steer, drag right=altitude/throttle,
//   double-tap=AutoPilot/Manual) + live FPS/P99/GPU MHz/SoC/Batt HUD + quality preset bar.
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

struct SkyUniforms {
    float camPos[4];      /* x, y, z, time */
    float camAngles[4];   /* yaw, pitch, roll, aspect */
    float sunDir[4];      /* nx, ny, nz, speed */
    uint32_t quality;     /* 1=Balanced, 2=High, 3=Ultra Volumetric */
    uint32_t width;
    uint32_t height;
    uint32_t pad;
};

static NSString *const kRedwoodSkyMSL = @R"MSL(
#include <metal_stdlib>
using namespace metal;

struct SkyUniforms {
    float4 camPos;
    float4 camAngles;
    float4 sunDir;
    uint   quality;
    uint   width;
    uint   height;
    uint   pad;
};

struct QuadOut {
    float4 pos [[position]];
    float2 uv;
};

vertex QuadOut skyVertex(uint vid [[vertex_id]]) {
    const float2 verts[3] = { float2(-1.0f, -1.0f), float2(3.0f, -1.0f), float2(-1.0f, 3.0f) };
    QuadOut o;
    o.pos = float4(verts[vid], 0.0f, 1.0f);
    o.uv = verts[vid];
    return o;
}

static float hash21(float2 p) {
    p = fract(p * float2(123.34f, 456.21f));
    p += dot(p, p + 45.32f);
    return fract(p.x * p.y);
}

static float noise2d(float2 p) {
    float2 i = floor(p);
    float2 f = fract(p);
    float2 u = f * f * (3.0f - 2.0f * f);
    float a = hash21(i + float2(0.0f, 0.0f));
    float b = hash21(i + float2(1.0f, 0.0f));
    float c = hash21(i + float2(0.0f, 1.0f));
    float d = hash21(i + float2(1.0f, 1.0f));
    return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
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

static float terrainHeight(float2 p, uint octaves) {
    const float2x2 rot = float2x2(float2(0.80f, -0.60f), float2(0.60f, 0.80f));
    float2 q = p * 0.045f;
    float h = 0.0f;
    float amp = 14.5f;
    for (uint i = 0u; i < octaves; ++i) {
        float n = noise2d(q);
        float ridge = 1.0f - abs(n * 2.0f - 1.0f);
        h += amp * (ridge * ridge * 0.72f + n * 0.28f);
        q = rot * q * 2.04f + float2(1.7f, 9.2f);
        amp *= 0.48f;
    }
    /* Carve ocean channels & archipelago peaks */
    float basin = noise2d(p * 0.012f + float2(3.1f, -1.7f));
    return h - 10.5f - (1.0f - basin) * 7.0f;
}

static float3 terrainNormal(float2 p, float eps, uint octaves) {
    float hL = terrainHeight(p - float2(eps, 0.0f), octaves);
    float hR = terrainHeight(p + float2(eps, 0.0f), octaves);
    float hD = terrainHeight(p - float2(0.0f, eps), octaves);
    float hU = terrainHeight(p + float2(0.0f, eps), octaves);
    return normalize(float3(hL - hR, 2.0f * eps, hD - hU));
}

static float cloudDensity(float3 p, float time, uint octaves) {
    float3 q = p * float3(0.022f, 0.055f, 0.022f) + float3(time * 0.08f, 0.0f, time * 0.04f);
    float f = 0.0f, amp = 0.55f;
    for (uint i = 0u; i < octaves; ++i) {
        f += amp * noise3d(q);
        q = q * 2.07f + float3(5.3f, 2.1f, 8.7f);
        amp *= 0.48f;
    }
    float hNorm = clamp((p.y - 26.0f) / 14.0f, 0.0f, 1.0f);
    float envelope = smoothstep(0.0f, 0.25f, hNorm) * smoothstep(1.0f, 0.45f, hNorm);
    return max(f * envelope - 0.34f, 0.0f) * 2.2f;
}

static float3 skyColor(float3 rd, float3 sunDir) {
    float sunAmt = max(dot(rd, sunDir), 0.0f);
    float y = max(rd.y, 0.0f);
    float3 zenith = float3(0.09f, 0.28f, 0.72f);
    float3 horizon = float3(0.72f, 0.84f, 0.96f);
    float3 sunset = float3(1.15f, 0.52f, 0.22f);
    float3 col = mix(horizon, zenith, pow(y, 0.52f));
    col += sunset * pow(sunAmt, 6.0f) * 0.55f;
    col += float3(4.5f, 3.4f, 2.1f) * pow(sunAmt, 180.0f);
    col += float3(18.0f, 14.0f, 9.0f) * smoothstep(0.9992f, 0.99985f, sunAmt);
    return col;
}

static float3 oceanWaveNormal(float2 p, float t) {
    float2 d = float2(0.0f);
    float freq = 0.35f, amp = 0.09f;
    for (int i = 0; i < 4; ++i) {
        float ang = float(i) * 1.17f + 0.35f;
        float2 dir = float2(cos(ang), sin(ang));
        float ph = dot(p, dir) * freq + t * (1.4f + float(i) * 0.55f);
        d += dir * (cos(ph) * amp * freq);
        freq *= 1.85f;
        amp *= 0.55f;
    }
    return normalize(float3(-d.x, 1.0f, -d.y));
}

static float3 acesFilmic(float3 x) {
    return clamp((x * (2.51f * x + 0.03f)) / (x * (2.43f * x + 0.59f) + 0.14f), 0.0f, 1.0f);
}

fragment float4 skyFragment(QuadOut in [[stage_in]], constant SkyUniforms &u [[buffer(0)]]) {
    float time = u.camPos.w;
    float3 ro = u.camPos.xyz;
    float yaw = u.camAngles.x;
    float pitch = u.camAngles.y;
    float roll = u.camAngles.z;
    float aspect = u.camAngles.w;
    float3 sunDir = normalize(u.sunDir.xyz);

    /* Camera basis (yaw, pitch, roll) */
    float cy = cos(yaw), sy = sin(yaw);
    float cp = cos(pitch), sp = sin(pitch);
    float cr = cos(roll), sr = sin(roll);
    float3 fwd = normalize(float3(sy * cp, sp, -cy * cp));
    float3 right0 = normalize(cross(fwd, float3(0.0f, 1.0f, 0.0f)));
    float3 up0 = cross(right0, fwd);
    float3 right = right0 * cr + up0 * sr;
    float3 up = -right0 * sr + up0 * cr;

    float2 ndc = float2(in.uv.x * aspect, in.uv.y);
    float3 rd = normalize(fwd * 1.35f + right * ndc.x + up * ndc.y);

    uint terrSteps = (u.quality >= 3u) ? 96u : (u.quality == 2u ? 64u : 42u);
    uint terrOct   = (u.quality >= 3u) ? 6u  : (u.quality == 2u ? 5u  : 4u);
    uint cloudSteps = (u.quality >= 3u) ? 32u : (u.quality == 2u ? 20u : 12u);
    uint cloudOct   = (u.quality >= 3u) ? 4u  : 3u;

    float3 col = skyColor(rd, sunDir);
    float maxDist = 220.0f;
    float hitT = maxDist;
    bool hitTerrain = false;

    /* 1. Raymarch Alpine Archipelago Terrain */
    float t = 0.5f;
    float prevH = 0.0f, prevY = 0.0f;
    for (uint i = 0u; i < terrSteps; ++i) {
        float3 p = ro + rd * t;
        if (p.y > 32.0f && rd.y > 0.0f) break;
        float h = terrainHeight(p.xz, terrOct);
        if (p.y < h) {
            /* Linear refinement */
            float denom = max((prevY - prevH) - (p.y - h), 1e-4f);
            float frac = clamp((prevY - prevH) / denom, 0.0f, 1.0f);
            hitT = mix(t * 0.92f, t, frac);
            hitTerrain = true;
            break;
        }
        prevH = h;
        prevY = p.y;
        t += max(0.35f, (p.y - h) * 0.42f + t * 0.018f);
        if (t > maxDist) break;
    }

    /* 2. Check Dynamic Ocean Plane (y = 0.0) */
    bool hitOcean = false;
    float oceanT = maxDist;
    if (rd.y < -0.0005f && ro.y > 0.0f) {
        oceanT = -ro.y / rd.y;
        if (oceanT > 0.1f && oceanT < hitT) {
            hitOcean = true;
            hitTerrain = false;
            hitT = oceanT;
        }
    }

    if (hitTerrain) {
        float3 p = ro + rd * hitT;
        float3 N = terrainNormal(p.xz, max(0.08f, hitT * 0.0025f), terrOct + 1u);
        float slope = clamp(1.0f - N.y, 0.0f, 1.0f);
        float snow = smoothstep(5.5f, 10.5f, p.y - slope * 6.5f);
        float grass = smoothstep(0.6f, 2.2f, p.y) * (1.0f - smoothstep(0.32f, 0.62f, slope));
        float3 sandCol = float3(0.62f, 0.55f, 0.38f);
        float3 grassCol = float3(0.11f, 0.28f, 0.10f);
        float3 rockCol = float3(0.26f, 0.24f, 0.23f);
        float3 snowCol = float3(0.92f, 0.95f, 1.00f);
        float3 alb = mix(sandCol, rockCol, smoothstep(0.2f, 1.4f, p.y));
        alb = mix(alb, grassCol, grass);
        alb = mix(alb, snowCol, snow);

        /* Soft terrain shadow march */
        float sh = 1.0f;
        float st = 0.8f;
        for (int s = 0; s < 10; ++s) {
            float3 sp = p + sunDir * st;
            float dh = sp.y - terrainHeight(sp.xz, 3u);
            sh = min(sh, clamp(dh * 1.4f / st, 0.15f, 1.0f));
            st += 2.2f + st * 0.25f;
        }

        float ndl = max(dot(N, sunDir), 0.0f);
        float3 sunLight = float3(2.8f, 2.3f, 1.7f) * ndl * sh;
        float3 skyAmb = float3(0.24f, 0.38f, 0.62f) * (0.45f + 0.55f * max(N.y, 0.0f));
        float3 bounce = float3(0.28f, 0.22f, 0.15f) * max(-N.y * 0.5f + 0.5f, 0.0f) * 0.25f;
        col = alb * (sunLight + skyAmb + bounce);

        float fog = 1.0f - exp(-hitT * 0.0065f);
        col = mix(col, skyColor(float3(rd.x, max(rd.y, 0.02f), rd.z), sunDir), fog);
    } else if (hitOcean) {
        float3 p = ro + rd * hitT;
        float3 N = oceanWaveNormal(p.xz, time);
        float3 V = -rd;
        float ndv = max(dot(N, V), 0.01f);
        float fresnel = 0.02f + 0.98f * pow(1.0f - ndv, 5.0f);
        float3 R = reflect(rd, N);
        R.y = max(R.y, 0.02f);
        float3 refl = skyColor(R, sunDir);

        /* Shallow-water coastal turquoise tint */
        float depth = max(0.0f, -terrainHeight(p.xz, 3u));
        float3 deepWater = float3(0.01f, 0.08f, 0.18f);
        float3 shallowWater = float3(0.04f, 0.36f, 0.42f);
        float3 waterCol = mix(shallowWater, deepWater, smoothstep(0.0f, 6.5f, depth));
        float3 H = normalize(sunDir + V);
        float glint = pow(max(dot(N, H), 0.0f), 260.0f) * 12.0f;
        col = mix(waterCol, refl, fresnel) + float3(2.5f, 2.0f, 1.3f) * glint;

        float fog = 1.0f - exp(-hitT * 0.0055f);
        col = mix(col, skyColor(float3(rd.x, max(rd.y, 0.02f), rd.z), sunDir), fog);
    }

    /* 3. Volumetric 3D Cloud Layer (y in [26, 40]) */
    if (rd.y > -0.08f) {
        float t0 = (26.0f - ro.y) / (abs(rd.y) < 1e-4f ? 1e-4f : rd.y);
        float t1 = (40.0f - ro.y) / (abs(rd.y) < 1e-4f ? 1e-4f : rd.y);
        float cStart = max(min(t0, t1), 1.0f);
        float cEnd = min(max(t0, t1), min(hitT, 240.0f));
        if (cEnd > cStart && cStart < 200.0f) {
            float dt = (cEnd - cStart) / float(cloudSteps);
            float trans = 1.0f;
            float3 accum = float3(0.0f);
            float cosTheta = dot(rd, sunDir);
            float hg = 0.65f + 0.85f * pow(max(cosTheta, 0.0f), 6.0f);
            float ct = cStart + dt * hash21(in.uv * 417.3f + fract(time));
            for (uint s = 0u; s < cloudSteps; ++s) {
                float3 cp = ro + rd * ct;
                float d = cloudDensity(cp, time, cloudOct);
                if (d > 0.002f) {
                    float dSun = cloudDensity(cp + sunDir * 3.5f, time, 2u);
                    float lit = exp(-dSun * 1.8f);
                    float3 cCol = mix(float3(0.32f, 0.42f, 0.58f), float3(1.45f, 1.32f, 1.15f) * hg, lit);
                    float alpha = 1.0f - exp(-d * dt * 0.22f);
                    accum += trans * cCol * alpha;
                    trans *= (1.0f - alpha);
                    if (trans < 0.04f) break;
                }
                ct += dt;
            }
            col = col * trans + accum;
        }
    }

    float3 mapped = pow(acesFilmic(col * 0.85f), float3(1.0f / 2.2f));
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

static int cmpDouble(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

@interface RedwoodSkyEngine : NSObject {
    id<MTLBuffer> _uniformBuf[2];
}
@property(nonatomic, strong) id<MTLDevice> device;
@property(nonatomic, strong) id<MTLCommandQueue> queue;
@property(nonatomic, strong) id<MTLRenderPipelineState> skyPipe;
@property(nonatomic, assign) uint32_t width;
@property(nonatomic, assign) uint32_t height;
@property(nonatomic, assign) uint32_t quality;
@property(nonatomic, assign) float camX;
@property(nonatomic, assign) float camY;
@property(nonatomic, assign) float camZ;
@property(nonatomic, assign) float yaw;
@property(nonatomic, assign) float pitch;
@property(nonatomic, assign) float roll;
@property(nonatomic, assign) float speed;
@property(nonatomic, assign) double compileMs;
- (BOOL)setupWithWidth:(uint32_t)w height:(uint32_t)h quality:(uint32_t)q;
- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)idx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable onComplete:(void (^)(void))onComplete;
@end

@implementation RedwoodSkyEngine
- (BOOL)setupWithWidth:(uint32_t)w height:(uint32_t)h quality:(uint32_t)q {
    self.width = w;
    self.height = h;
    self.quality = q;
    self.camX = 0.0f; self.camY = 18.0f; self.camZ = 0.0f;
    self.yaw = 0.35f; self.pitch = -0.14f; self.roll = 0.0f;
    self.speed = 11.5f;

    self.device = MTLCreateSystemDefaultDevice();
    if (!self.device) return NO;
    printf("[sky3d] device: %s\n", self.device.name.UTF8String);
    self.queue = [self.device newCommandQueue];
    if (!self.queue) return NO;

    uint64_t t0 = nowNs();
    NSError *err = nil;
    id<MTLLibrary> lib = [self.device newLibraryWithSource:kRedwoodSkyMSL options:nil error:&err];
    if (!lib) {
        fprintf(stderr, "[sky3d] MSL compile failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }
    MTLRenderPipelineDescriptor *pd = [MTLRenderPipelineDescriptor new];
    pd.vertexFunction = [lib newFunctionWithName:@"skyVertex"];
    pd.fragmentFunction = [lib newFunctionWithName:@"skyFragment"];
    pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    self.skyPipe = [self.device newRenderPipelineStateWithDescriptor:pd error:&err];
    if (!self.skyPipe) {
        fprintf(stderr, "[sky3d] skyPipe failed: %s\n", err.localizedDescription.UTF8String);
        return NO;
    }
    self.compileMs = (double)(nowNs() - t0) / 1e6;
    for (int i = 0; i < 2; i++) {
        _uniformBuf[i] = [self.device newBufferWithLength:256 options:MTLResourceStorageModeShared];
    }
    return YES;
}

- (id<MTLCommandBuffer>)encodeFrameIndex:(uint32_t)idx time:(float)t outputTexture:(id<MTLTexture>)outTex drawable:(id<CAMetalDrawable>)drawable onComplete:(void (^)(void))onComplete {
    uint32_t slot = idx & 1u;
    SkyUniforms *u = (SkyUniforms *)_uniformBuf[slot].contents;
    u->camPos[0] = self.camX; u->camPos[1] = self.camY; u->camPos[2] = self.camZ; u->camPos[3] = t;
    u->camAngles[0] = self.yaw; u->camAngles[1] = self.pitch; u->camAngles[2] = self.roll;
    u->camAngles[3] = (float)outTex.width / (float)outTex.height;
    float sunAng = 0.45f + 0.15f * sinf(t * 0.08f);
    u->sunDir[0] = cosf(sunAng) * 0.85f;
    u->sunDir[1] = 0.28f + 0.08f * cosf(t * 0.06f);
    u->sunDir[2] = -sinf(sunAng) * 0.85f;
    u->sunDir[3] = self.speed;
    u->quality = self.quality;
    u->width = (uint32_t)outTex.width;
    u->height = (uint32_t)outTex.height;
    u->pad = 0;

    id<MTLCommandBuffer> cb = [self.queue commandBuffer];
    MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
    rp.colorAttachments[0].texture = outTex;
    rp.colorAttachments[0].loadAction = MTLLoadActionDontCare;
    rp.colorAttachments[0].storeAction = MTLStoreActionStore;
    id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rp];
    [enc setRenderPipelineState:self.skyPipe];
    [enc setFragmentBuffer:_uniformBuf[slot] offset:0 atIndex:0];
    [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [enc endEncoding];

    if (drawable) [cb presentDrawable:drawable];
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

static int runHeadless(uint32_t w, uint32_t h, uint32_t quality, uint32_t frames, uint32_t sustainedSec, uint32_t intervalSec, bool jsonOut) {
    RedwoodSkyEngine *eng = [RedwoodSkyEngine new];
    if (![eng setupWithWidth:w height:h quality:quality]) return 1;

    MTLTextureDescriptor *desc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:w height:h mipmapped:NO];
    desc.storageMode = MTLStorageModeShared;
    desc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    id<MTLTexture> outTex = [eng.device newTextureWithDescriptor:desc];
    if (!outTex) return 1;

    id<MTLCommandBuffer> inflight[2] = { nil, nil };
    for (uint32_t f = 0; f < 4u; f++) {
        @autoreleasepool {
            uint32_t slot = f & 1u;
            if (inflight[slot]) { [inflight[slot] waitUntilCompleted]; inflight[slot] = nil; }
            eng.camZ -= 0.4f;
            inflight[slot] = [eng encodeFrameIndex:f time:(float)f * 0.016f outputTexture:outTex drawable:nil onComplete:nil];
        }
    }
    for (int i = 0; i < 2; i++) {
        if (inflight[i]) { [inflight[i] waitUntilCompleted]; inflight[i] = nil; }
    }

    if (sustainedSec > 0u) {
        if (intervalSec < 1u) intervalSec = 10u;
        uint64_t tStart = nowNs(), tEnd = tStart + (uint64_t)sustainedSec * 1000000000ull;
        uint64_t bStart = tStart, nextB = tStart + (uint64_t)intervalSec * 1000000000ull;
        double *bms = (double *)calloc(4096, sizeof(double));
        uint32_t bc = 0, fIdx = 0;
        uint64_t tot = 0;
        double initFps = 0.0, finFps = 0.0;
        int peakSoc = 0, peakBatt = 0;
        while (nowNs() < tEnd) {
            @autoreleasepool {
                uint32_t slot = fIdx & 1u;
                uint64_t ft0 = nowNs();
                if (inflight[slot]) { [inflight[slot] waitUntilCompleted]; inflight[slot] = nil; }
                eng.yaw = 0.35f + 0.45f * sinf((float)fIdx * 0.01f);
                eng.camX += sinf(eng.yaw) * 0.35f;
                eng.camZ -= cosf(eng.yaw) * 0.35f;
                inflight[slot] = [eng encodeFrameIndex:fIdx time:(float)fIdx * 0.016f outputTexture:outTex drawable:nil onComplete:nil];
                uint64_t ft1 = nowNs();
                if (bc < 4096u) bms[bc++] = (double)(ft1 - ft0) / 1e6;
                fIdx++; tot++;
                if (ft1 >= nextB || ft1 >= tEnd) {
                    double ws = (double)(ft1 - bStart) / 1e9;
                    double fps = ws > 0.01 ? (double)bc / ws : 0.0;
                    if (bc > 1) qsort(bms, bc, sizeof(double), cmpDouble);
                    double p99 = bc ? bms[(uint32_t)((double)(bc - 1) * 0.99)] : 0.0;
                    char gs[256], fs[256];
                    readSysctl("hw.nx789j_gpu_stats", gs, sizeof(gs));
                    readSysctl("hw.nx789j_fan_stats", fs, sizeof(fs));
                    int mhz = parseStatInt(gs, "cur_mhz", 0), soc = parseStatInt(fs, "soc_dc", 0), batt = parseStatInt(fs, "batt_c", 0);
                    if (soc > peakSoc) peakSoc = soc;
                    if (batt > peakBatt) peakBatt = batt;
                    if (initFps <= 0.0) initFps = fps;
                    finFps = fps;
                    uint32_t el = (uint32_t)((ft1 - tStart + 500000000ull) / 1000000000ull);
                    printf("[sky3d:sustained t=%3us] FPS=%6.2f p99=%5.2f ms | GPU=%d MHz | SoC=%.1fC | Batt=%dC\n",
                           el, fps, p99, mhz, (double)soc / 10.0, batt);
                    if (jsonOut) {
                        printf("JSON_BUCKET:{\"suite\":\"sky3d_volumetric\",\"sec\":%u,\"fps\":%.3f,\"p99_ms\":%.3f,\"gpu_mhz\":%d,\"soc_c\":%.1f,\"batt_c\":%d}\n",
                               el, fps, p99, mhz, (double)soc / 10.0, batt);
                    }
                    bc = 0; bStart = ft1; nextB = ft1 + (uint64_t)intervalSec * 1000000000ull;
                }
            }
        }
        for (int i = 0; i < 2; i++) if (inflight[i]) [inflight[i] waitUntilCompleted];
        double tw = (double)(nowNs() - tStart) / 1e9;
        double stab = initFps > 0.01 ? (finFps / initFps) * 100.0 : 100.0;
        if (jsonOut) {
            printf("JSON_SUSTAINED:{\"suite\":\"sky3d_volumetric\",\"duration_s\":%.2f,\"total_frames\":%llu,\"avg_fps\":%.3f,\"stability_pct\":%.2f,\"peak_soc_c\":%.1f,\"peak_batt_c\":%d}\n",
                   tw, (unsigned long long)tot, tw > 0.01 ? (double)tot / tw : 0.0, stab, (double)peakSoc / 10.0, peakBatt);
        }
        free(bms);
        return 0;
    }

    double *ms = (double *)calloc(frames, sizeof(double));
    uint64_t tStart = nowNs();
    for (uint32_t f = 0; f < frames; f++) {
        @autoreleasepool {
            uint32_t slot = f & 1u;
            uint64_t ft0 = nowNs();
            if (inflight[slot]) { [inflight[slot] waitUntilCompleted]; inflight[slot] = nil; }
            eng.yaw = 0.35f + 0.35f * sinf((float)f * 0.03f);
            eng.camX += sinf(eng.yaw) * 0.4f;
            eng.camZ -= cosf(eng.yaw) * 0.4f;
            inflight[slot] = [eng encodeFrameIndex:f time:(float)f * 0.016f outputTexture:outTex drawable:nil onComplete:nil];
            uint64_t ft1 = nowNs();
            ms[f] = (double)(ft1 - ft0) / 1e6;
        }
    }
    for (int i = 0; i < 2; i++) if (inflight[i]) [inflight[i] waitUntilCompleted];
    double wallS = (double)(nowNs() - tStart) / 1e9;
    uint32_t px[1024] = {0};
    [outTex getBytes:px bytesPerRow:32 * 4 fromRegion:MTLRegionMake2D(w / 2 - 16, h / 2 - 16, 32, 32) mipmapLevel:0];
    uint32_t lit = 0;
    for (int i = 0; i < 1024; i++) if ((px[i] & 0x00ffffffu) > 0x00101010u) lit++;

    double sum = 0.0;
    for (uint32_t i = 0; i < frames; i++) sum += ms[i];
    qsort(ms, frames, sizeof(double), cmpDouble);
    double fps = (double)frames / wallS;
    double avg = sum / (double)frames;
    double p99 = ms[(uint32_t)((double)(frames - 1) * 0.99)];
    printf("[sky3d:volumetric_raymarch] %ux%u q=%u compile=%.1fms | FPS=%.2f | avg=%.2f p99=%.2f max=%.2f ms | lit_px=%u/1024\n",
           w, h, quality, eng.compileMs, fps, avg, p99, ms[frames - 1], lit);
    if (jsonOut) {
        printf("JSON_RESULT:{\"suite\":\"sky3d_volumetric\",\"w\":%u,\"h\":%u,\"quality\":%u,\"compile_ms\":%.2f,\"fps\":%.3f,\"avg_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f,\"lit_px\":%u}\n",
               w, h, quality, eng.compileMs, fps, avg, p99, ms[frames - 1], lit);
    }
    free(ms);
    return 0;
}

@interface RedwoodSkyViewController : UIViewController {
    double _frameMsRing[120];
    uint32_t _ringCount;
    uint32_t _ringPos;
    dispatch_semaphore_t _inflightSem;
}
@property(nonatomic, strong) CAMetalLayer *metalLayer;
@property(nonatomic, strong) RedwoodSkyEngine *engine;
@property(nonatomic, strong) CADisplayLink *displayLink;
@property(nonatomic, strong) UILabel *hudLabel;
@property(nonatomic, strong) UISegmentedControl *qualityControl;
@property(nonatomic, strong) UIButton *pilotButton;
@property(nonatomic, assign) uint32_t nativeW;
@property(nonatomic, assign) uint32_t nativeH;
@property(nonatomic, assign) uint32_t frameIdx;
@property(nonatomic, assign) uint64_t lastHudNs;
@property(nonatomic, assign) uint64_t lastTickNs;
@property(nonatomic, assign) uint32_t framesInWindow;
@property(nonatomic, assign) BOOL autoPilot;
@property(nonatomic, assign) float simTime;
@end

@implementation RedwoodSkyViewController
- (BOOL)prefersStatusBarHidden { return YES; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor blackColor];
    _inflightSem = dispatch_semaphore_create(2);
    self.autoPilot = YES;

    CGFloat scale = [UIScreen mainScreen].nativeScale;
    CGSize sz = self.view.bounds.size;
    self.nativeW = (uint32_t)(sz.width * scale);
    self.nativeH = (uint32_t)(sz.height * scale);
    if (self.nativeW < 320) self.nativeW = 1216;
    if (self.nativeH < 320) self.nativeH = 2688;

    uint32_t initW = (self.nativeW * 75u / 100u) & ~15u;
    uint32_t initH = (self.nativeH * 75u / 100u) & ~15u;
    self.engine = [RedwoodSkyEngine new];
    if (![self.engine setupWithWidth:initW height:initH quality:2]) return;

    self.metalLayer = [CAMetalLayer layer];
    self.metalLayer.device = self.engine.device;
    self.metalLayer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    self.metalLayer.framebufferOnly = YES;
    self.metalLayer.maximumDrawableCount = 3;
    self.metalLayer.frame = self.view.bounds;
    self.metalLayer.contentsScale = scale;
    self.metalLayer.drawableSize = CGSizeMake(initW, initH);
    [self.view.layer addSublayer:self.metalLayer];

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPan:)];
    [self.view addGestureRecognizer:pan];
    UITapGestureRecognizer *dtap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onDoubleTap:)];
    dtap.numberOfTapsRequired = 2;
    [self.view addGestureRecognizer:dtap];

    self.hudLabel = [[UILabel alloc] initWithFrame:CGRectMake(12, 48, sz.width - 24, 72)];
    self.hudLabel.numberOfLines = 3;
    self.hudLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
    self.hudLabel.textColor = [UIColor colorWithRed:0.35 green:0.95 blue:1.0 alpha:1.0];
    self.hudLabel.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.65];
    self.hudLabel.layer.cornerRadius = 10.0;
    self.hudLabel.clipsToBounds = YES;
    self.hudLabel.textAlignment = NSTextAlignmentCenter;
    self.hudLabel.text = @"Redwood Sky 3D — Volumetric Clouds + Ocean\nInitializing Adreno 830 Raymarch Engine...";
    [self.view addSubview:self.hudLabel];

    CGFloat barY = sz.height - 86.0;
    self.qualityControl = [[UISegmentedControl alloc] initWithItems:@[@"720p Fast", @"1080p High", @"2.7K Native", @"Ultra 3D"]];
    self.qualityControl.frame = CGRectMake(12, barY, sz.width - 108, 38);
    self.qualityControl.selectedSegmentIndex = 1;
    self.qualityControl.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.78];
    self.qualityControl.selectedSegmentTintColor = [UIColor colorWithRed:0.10 green:0.52 blue:0.88 alpha:0.95];
    [self.qualityControl setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor],
                                                  NSFontAttributeName: [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold]}
                                       forState:UIControlStateNormal];
    [self.qualityControl addTarget:self action:@selector(onQualityChanged:) forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.qualityControl];

    self.pilotButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.pilotButton.frame = CGRectMake(sz.width - 88, barY, 76, 38);
    self.pilotButton.backgroundColor = [UIColor colorWithRed:0.15 green:0.62 blue:0.38 alpha:0.9];
    self.pilotButton.layer.cornerRadius = 8.0;
    self.pilotButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightBold];
    [self.pilotButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.pilotButton setTitle:@"Auto" forState:UIControlStateNormal];
    [self.pilotButton addTarget:self action:@selector(onTogglePilot:) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.pilotButton];

    self.lastHudNs = nowNs();
    self.lastTickNs = self.lastHudNs;
    self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onTick:)];
    if (@available(iOS 15.0, *)) {
        self.displayLink.preferredFrameRateRange = CAFrameRateRangeMake(60, 144, 144);
    }
    [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
}

- (void)onQualityChanged:(UISegmentedControl *)s {
    NSInteger idx = s.selectedSegmentIndex;
    uint32_t sc = (idx == 0) ? 55u : (idx == 1 ? 75u : 100u);
    uint32_t w = (self.nativeW * sc / 100u) & ~15u;
    uint32_t h = (self.nativeH * sc / 100u) & ~15u;
    self.engine.quality = (idx == 0) ? 1u : (idx >= 3 ? 3u : 2u);
    self.metalLayer.drawableSize = CGSizeMake(w, h);
}

- (void)onTogglePilot:(UIButton *)b {
    self.autoPilot = !self.autoPilot;
    [b setTitle:(self.autoPilot ? @"Auto" : @"Manual") forState:UIControlStateNormal];
}

- (void)onDoubleTap:(UITapGestureRecognizer *)g {
    [self onTogglePilot:self.pilotButton];
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    CGPoint pt = [g locationInView:self.view];
    CGPoint d = [g translationInView:self.view];
    [g setTranslation:CGPointZero inView:self.view];
    self.autoPilot = NO;
    [self.pilotButton setTitle:@"Manual" forState:UIControlStateNormal];
    if (pt.x < self.view.bounds.size.width * 0.5) {
        self.engine.yaw += (float)d.x * 0.0055f;
        self.engine.pitch = fminf(0.75f, fmaxf(-0.75f, self.engine.pitch - (float)d.y * 0.0045f));
        self.engine.roll = fminf(0.45f, fmaxf(-0.45f, (float)d.x * 0.015f));
    } else {
        self.engine.camY = fminf(55.0f, fmaxf(4.0f, self.engine.camY - (float)d.y * 0.08f));
        self.engine.speed = fminf(36.0f, fmaxf(2.0f, self.engine.speed + (float)d.x * 0.08f));
    }
}

- (void)onTick:(CADisplayLink *)link {
    @autoreleasepool {
        if (dispatch_semaphore_wait(_inflightSem, dispatch_time(DISPATCH_TIME_NOW, 16000000ll)) != 0) return;
        id<CAMetalDrawable> drawable = [self.metalLayer nextDrawable];
        if (!drawable) { dispatch_semaphore_signal(_inflightSem); return; }

        uint64_t now = nowNs();
        double dtMs = (double)(now - self.lastTickNs) / 1e6;
        self.lastTickNs = now;
        if (dtMs > 0.1 && dtMs < 500.0) {
            _frameMsRing[_ringPos] = dtMs;
            _ringPos = (_ringPos + 1u) % 120u;
            if (_ringCount < 120u) _ringCount++;
        }
        float dt = (dtMs > 1.0 && dtMs < 100.0) ? (float)(dtMs / 1000.0) : 0.016f;
        self.simTime += dt;
        if (self.autoPilot) {
            float targetYaw = 0.5f * sinf(self.simTime * 0.17f);
            self.engine.roll = (targetYaw - self.engine.yaw) * 0.9f;
            self.engine.yaw = targetYaw;
            self.engine.pitch = -0.12f + 0.08f * sinf(self.simTime * 0.23f);
            self.engine.camY = 18.0f + 5.0f * sinf(self.simTime * 0.19f);
        } else {
            self.engine.roll *= 0.92f;
        }
        self.engine.camX += sinf(self.engine.yaw) * self.engine.speed * dt;
        self.engine.camZ -= cosf(self.engine.yaw) * self.engine.speed * dt;

        dispatch_semaphore_t sem = _inflightSem;
        (void)[self.engine encodeFrameIndex:self.frameIdx++ time:self.simTime outputTexture:drawable.texture drawable:drawable onComplete:^{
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
            char gs[256], fs[256];
            readSysctl("hw.nx789j_gpu_stats", gs, sizeof(gs));
            readSysctl("hw.nx789j_fan_stats", fs, sizeof(fs));
            int mhz = parseStatInt(gs, "cur_mhz", 0);
            int soc = parseStatInt(fs, "soc_dc", 0);
            int batt = parseStatInt(fs, "batt_c", 0);
            self.hudLabel.text = [NSString stringWithFormat:
                @"Sky3D Volumetric | %.1f FPS (avg %.1f / p99 %.1f ms)\nGPU %d MHz | SoC %.1fC | Batt %dC | %.0fx%.0f Q%u\nALT %.0fm · SPD %.0f | L-Drag Steer · R-Drag Alt/Spd",
                fps, avgMs, p99Ms, mhz, (double)soc / 10.0, batt,
                self.metalLayer.drawableSize.width, self.metalLayer.drawableSize.height, self.engine.quality,
                self.engine.camY * 10.0f, self.engine.speed * 12.0f];
            self.framesInWindow = 0;
            self.lastHudNs = now;
        }
    }
}
@end

@interface RedwoodSkyAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation RedwoodSkyAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    self.window.rootViewController = [RedwoodSkyViewController new];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    bool headless = false, jsonOut = false;
    uint32_t w = 1216, h = 2688, quality = 2, frames = 30, sustainedSec = 0, intervalSec = 10;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--headless")) headless = true;
        else if (!strcmp(argv[i], "--json")) jsonOut = true;
        else if (!strcmp(argv[i], "--width") && i + 1 < argc) w = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--height") && i + 1 < argc) h = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--quality") && i + 1 < argc) quality = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--frames") && i + 1 < argc) frames = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sustained") && i + 1 < argc) { sustainedSec = (uint32_t)atoi(argv[++i]); headless = true; }
        else if (!strcmp(argv[i], "--interval") && i + 1 < argc) intervalSec = (uint32_t)atoi(argv[++i]);
    }
    @autoreleasepool {
        if (headless) {
            return runHeadless(w, h, quality, frames, sustainedSec, intervalSec, jsonOut);
        }
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([RedwoodSkyAppDelegate class]));
    }
}
