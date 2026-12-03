#version 450

layout(push_constant) uniform Push {
    float u_time;
    float u_aspect;
    uint  u_seg_u;
    uint  u_seg_v;
    uint  u_instances;
    uint  u_complexity;
    uint  u_pad0;
    uint  u_pad1;
} pc;

layout(location = 0) in vec3 v_world_pos;
layout(location = 1) in vec3 v_normal;
layout(location = 2) in vec3 v_albedo;
layout(location = 3) in vec2 v_mat;

layout(location = 0) out vec4 o_color;

const float PI = 3.14159265359;

float hash31(vec3 p) {
    p = fract(p * 0.1031);
    p += dot(p, p.yzx + 33.33);
    return fract((p.x + p.y) * p.z);
}

float noise3d(vec3 x) {
    vec3 i = floor(x);
    vec3 f = fract(x);
    f = f * f * (3.0 - 2.0 * f);
    float n000 = hash31(i + vec3(0.0, 0.0, 0.0));
    float n100 = hash31(i + vec3(1.0, 0.0, 0.0));
    float n010 = hash31(i + vec3(0.0, 1.0, 0.0));
    float n110 = hash31(i + vec3(1.0, 1.0, 0.0));
    float n001 = hash31(i + vec3(0.0, 0.0, 1.0));
    float n101 = hash31(i + vec3(1.0, 0.0, 1.0));
    float n011 = hash31(i + vec3(0.0, 1.0, 1.0));
    float n111 = hash31(i + vec3(1.0, 1.0, 1.0));
    float nx00 = mix(n000, n100, f.x);
    float nx10 = mix(n010, n110, f.x);
    float nx01 = mix(n001, n101, f.x);
    float nx11 = mix(n011, n111, f.x);
    float nxy0 = mix(nx00, nx10, f.y);
    float nxy1 = mix(nx01, nx11, f.y);
    return mix(nxy0, nxy1, f.z);
}

float fbm(vec3 p, uint octaves) {
    float sum = 0.0;
    float amp = 0.5;
    for (uint i = 0u; i < octaves; i++) {
        sum += amp * noise3d(p);
        p = p * 2.03 + vec3(1.7, 9.2, 4.3);
        amp *= 0.5;
    }
    return sum;
}

float dist_ggx(float ndoth, float rough) {
    float a = rough * rough;
    float a2 = a * a;
    float d = ndoth * ndoth * (a2 - 1.0) + 1.0;
    return a2 / max(PI * d * d, 1e-5);
}

float geom_smith(float ndotv, float ndotl, float rough) {
    float r = rough + 1.0;
    float k = (r * r) / 8.0;
    float gv = ndotv / (ndotv * (1.0 - k) + k);
    float gl = ndotl / (ndotl * (1.0 - k) + k);
    return gv * gl;
}

vec3 fresnel_schlick(float cos_theta, vec3 f0) {
    return f0 + (1.0 - f0) * pow(clamp(1.0 - cos_theta, 0.0, 1.0), 5.0);
}

vec3 aces_tonemap(vec3 x) {
    return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}

void main() {
    uint oct = clamp(pc.u_complexity, 1u, 8u);
    vec3 p = v_world_pos * 2.8 + vec3(0.0, 0.0, pc.u_time * 0.35);
    float h0 = fbm(p, oct);
    float hx = fbm(p + vec3(0.04, 0.0, 0.0), oct);
    float hy = fbm(p + vec3(0.0, 0.04, 0.0), oct);
    vec3 bump = vec3(h0 - hx, h0 - hy, 0.0) * 3.5;

    vec3 N = normalize(v_normal + bump);
    vec3 V = normalize(-v_world_pos);
    float ndotv = max(dot(N, V), 0.001);

    float metallic = v_mat.x;
    float roughness = clamp(v_mat.y + 0.15 * (h0 - 0.5), 0.06, 0.95);
    vec3 albedo = v_albedo * (0.75 + 0.5 * h0);
    vec3 F0 = mix(vec3(0.04), albedo, metallic);

    vec3 lights[4];
    lights[0] = vec3( 4.5 * cos(pc.u_time * 0.9),  3.2, -3.5 + 2.0 * sin(pc.u_time * 0.9));
    lights[1] = vec3(-4.5 * sin(pc.u_time * 0.7), -2.8, -4.0 + 2.5 * cos(pc.u_time * 0.7));
    lights[2] = vec3( 2.8 * sin(pc.u_time * 1.3),  4.2 * cos(pc.u_time * 0.5), -5.0);
    lights[3] = vec3( 0.0, -4.0, -2.5);

    vec3 lcolors[4];
    lcolors[0] = vec3(32.0, 26.0, 20.0);
    lcolors[1] = vec3(14.0, 22.0, 36.0);
    lcolors[2] = vec3(34.0, 12.0, 24.0);
    lcolors[3] = vec3(16.0, 30.0, 18.0);

    vec3 Lo = vec3(0.0);
    for (int i = 0; i < 4; i++) {
        vec3 Lvec = lights[i] - v_world_pos;
        float dist2 = max(dot(Lvec, Lvec), 0.25);
        vec3 L = Lvec * inversesqrt(dist2);
        vec3 H = normalize(V + L);
        float ndotl = max(dot(N, L), 0.0);
        float ndoth = max(dot(N, H), 0.0);
        float hdotv = max(dot(H, V), 0.0);

        float D = dist_ggx(ndoth, roughness);
        float G = geom_smith(ndotv, ndotl, roughness);
        vec3  F = fresnel_schlick(hdotv, F0);
        vec3 spec = (D * G * F) / max(4.0 * ndotv * ndotl, 0.001);
        vec3 kD = (vec3(1.0) - F) * (1.0 - metallic);
        Lo += (kD * albedo / PI + spec) * (lcolors[i] / dist2) * ndotl;
    }

    vec3 ambient = albedo * (0.08 + 0.06 * max(N.y, 0.0));
    vec3 rim = pow(1.0 - ndotv, 4.0) * mix(vec3(0.2, 0.4, 0.8), albedo, metallic) * 0.6;
    vec3 color = aces_tonemap(ambient + Lo + rim);
    color = pow(color, vec3(1.0 / 2.2));
    o_color = vec4(color, 1.0);
}
