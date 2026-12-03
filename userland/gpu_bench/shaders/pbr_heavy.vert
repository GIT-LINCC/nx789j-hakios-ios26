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

layout(location = 0) out vec3 v_world_pos;
layout(location = 1) out vec3 v_normal;
layout(location = 2) out vec3 v_albedo;
layout(location = 3) out vec2 v_mat; /* x = metallic, y = roughness */

const float PI = 3.14159265359;

vec3 torus_point(float u, float v, float R, float r, float twist) {
    float a = u * 2.0 * PI;
    float b = v * 2.0 * PI + twist * a;
    float wave = 0.08 * sin(5.0 * a + pc.u_time * 1.7) * cos(3.0 * b);
    float rr = r + wave;
    float c = R + rr * cos(b);
    return vec3(c * cos(a), rr * sin(b), c * sin(a));
}

void main() {
    uint seg_u = pc.u_seg_u;
    uint seg_v = pc.u_seg_v;
    uint quad_idx = uint(gl_VertexIndex) / 6u;
    uint corner   = uint(gl_VertexIndex) % 6u;
    uint iu = quad_idx % seg_u;
    uint iv = quad_idx / seg_u;

    uint du = (corner == 1u || corner == 2u || corner == 4u) ? 1u : 0u;
    uint dv = (corner == 2u || corner == 4u || corner == 5u) ? 1u : 0u;

    float u = float(iu + du) / float(seg_u);
    float v = float(iv + dv) / float(seg_v);

    uint inst = uint(gl_InstanceIndex);
    uint cols = 4u;
    uint gx = inst % cols;
    uint gy = inst / cols;
    float fx = (float(gx) - 1.5) * 1.55;
    float fy = (float(gy) - 1.5) * 1.85;
    float fz = -6.8 - 0.55 * sin(pc.u_time * 0.9 + float(inst) * 0.7);

    float phase = pc.u_time * (0.6 + 0.07 * float(inst)) + float(inst) * 1.13;
    vec3 p = torus_point(u, v, 0.52, 0.21, 1.0);
    float eps = 0.002;
    vec3 pu = torus_point(u + eps, v, 0.52, 0.21, 1.0) - p;
    vec3 pv = torus_point(u, v + eps, 0.52, 0.21, 1.0) - p;
    vec3 n = normalize(cross(pv, pu));

    float ca = cos(phase), sa = sin(phase);
    float cb = cos(phase * 0.63), sb = sin(phase * 0.63);
    mat3 ry = mat3(ca, 0.0, sa, 0.0, 1.0, 0.0, -sa, 0.0, ca);
    mat3 rx = mat3(1.0, 0.0, 0.0, 0.0, cb, -sb, 0.0, sb, cb);
    mat3 rot = ry * rx;

    vec3 wp = rot * p + vec3(fx, fy, fz);
    v_world_pos = wp;
    v_normal = normalize(rot * n);

    float hue = fract(float(inst) * 0.16180339 + 0.08);
    v_albedo = 0.25 + 0.65 * clamp(abs(fract(hue + vec3(0.0, 0.667, 0.333)) * 6.0 - 3.0) - 1.0, 0.0, 1.0);
    v_mat = vec2(0.15 + 0.8 * float(inst & 3u) / 3.0, 0.12 + 0.65 * float((inst >> 2u) & 3u) / 3.0);

    float fov = 1.0 / tan(0.62);
    float near_z = 0.2;
    float far_z = 40.0;
    float x_clip = (wp.x * fov / pc.u_aspect);
    float y_clip = -(wp.y * fov);
    float z_clip = (-wp.z * far_z - near_z * far_z) / (far_z - near_z);
    gl_Position = vec4(x_clip, y_clip, z_clip, -wp.z);
}
