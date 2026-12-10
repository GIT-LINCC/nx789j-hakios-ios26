// SPDX-License-Identifier: MIT
// Lean on-device OpenGL ES 3.0 smoke test for NX789J + RedwoodMetal_gpu36 + AppleMetalGLRenderer.
// Validates:
//   1. [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES3] != nil
//   2. Custom GLSL ES 3.00 VS+FS compilation (GLIR -> MTLCompiler type 7 -> AIR -> NBFunction)
//   3. Offscreen RGBA8 + Depth24 FBO completeness (maxFramebufferStorageBits), clear, draw, Y-orientation
//   4. Depth test + Scissor test
//   5. glBlitFramebuffer FBO -> FBO (setViewportTransformEnabled:NO pixel->NDC)
//   6. 4x MSAA renderbuffer + glBlitFramebuffer resolve (setColorResolveTexture: late resolve)
#import <Foundation/Foundation.h>
#import <OpenGLES/EAGL.h>
#import <OpenGLES/ES3/gl.h>
#import <OpenGLES/ES3/glext.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int gFailures = 0;

static void checkGL(const char *tag) {
    GLenum err = glGetError();
    if (err != GL_NO_ERROR) {
        fprintf(stderr, "FAIL [%s]: glGetError() = 0x%04x\n", tag, (unsigned)err);
        gFailures++;
    }
}

static void expectPixel(const uint8_t *rgba, int w, int x, int y,
                        uint8_t er, uint8_t eg, uint8_t eb, uint8_t ea,
                        int tol, const char *label) {
    const uint8_t *p = rgba + ((size_t)y * (size_t)w + (size_t)x) * 4u;
    int dr = abs((int)p[0] - (int)er);
    int dg = abs((int)p[1] - (int)eg);
    int db = abs((int)p[2] - (int)eb);
    int da = abs((int)p[3] - (int)ea);
    if (dr > tol || dg > tol || db > tol || da > tol) {
        fprintf(stderr, "FAIL [%s] pixel(%d,%d): got=(%u,%u,%u,%u) expect=(%u,%u,%u,%u) tol=%d\n",
                label, x, y, p[0], p[1], p[2], p[3], er, eg, eb, ea, tol);
        gFailures++;
    } else {
        printf("PASS [%s] pixel(%d,%d)=(%u,%u,%u,%u)\n", label, x, y, p[0], p[1], p[2], p[3]);
    }
}

static GLuint compileShader(GLenum kind, const char *src) {
    GLuint s = glCreateShader(kind);
    glShaderSource(s, 1, &src, NULL);
    glCompileShader(s);
    GLint ok = 0;
    glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[1024] = {};
        glGetShaderInfoLog(s, sizeof(log) - 1, NULL, log);
        fprintf(stderr, "FAIL compileShader(0x%x): %s\n", (unsigned)kind, log);
        gFailures++;
        glDeleteShader(s);
        return 0;
    }
    return s;
}

static GLuint linkProgram(const char *vsSrc, const char *fsSrc) {
    GLuint vs = compileShader(GL_VERTEX_SHADER, vsSrc);
    GLuint fs = compileShader(GL_FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return 0;
    GLuint prog = glCreateProgram();
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glLinkProgram(prog);
    glDeleteShader(vs);
    glDeleteShader(fs);
    GLint ok = 0;
    glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (!ok) {
        char log[1024] = {};
        glGetProgramInfoLog(prog, sizeof(log) - 1, NULL, log);
        fprintf(stderr, "FAIL linkProgram: %s\n", log);
        gFailures++;
        glDeleteProgram(prog);
        return 0;
    }
    return prog;
}

static void drawQuad(GLint posLoc, float x0, float y0, float x1, float y1, float z) {
    const float verts[12] = {
        x0, y0, z,
        x1, y0, z,
        x0, y1, z,
        x1, y1, z,
    };
    glEnableVertexAttribArray((GLuint)posLoc);
    glVertexAttribPointer((GLuint)posLoc, 3, GL_FLOAT, GL_FALSE, 0, verts);
    glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
}

int main(void) {
    @autoreleasepool {
        printf("=== gles3_smoke (NX789J AppleMetalGLRenderer + RedwoodMetal_gpu36) ===\n");
        EAGLContext *ctx = [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES3];
        if (!ctx) {
            fprintf(stderr, "FAIL: [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES3] returned nil\n");
            return 2;
        }
        if (![EAGLContext setCurrentContext:ctx]) {
            fprintf(stderr, "FAIL: [EAGLContext setCurrentContext:] returned NO\n");
            return 3;
        }
        printf("GL_VENDOR   = %s\n", (const char *)glGetString(GL_VENDOR) ?: "(null)");
        printf("GL_RENDERER = %s\n", (const char *)glGetString(GL_RENDERER) ?: "(null)");
        printf("GL_VERSION  = %s\n", (const char *)glGetString(GL_VERSION) ?: "(null)");
        printf("GL_SL_VER   = %s\n", (const char *)glGetString(GL_SHADING_LANGUAGE_VERSION) ?: "(null)");
        GLint maxTex = 0;
        glGetIntegerv(GL_MAX_TEXTURE_SIZE, &maxTex);
        printf("GL_MAX_TEXTURE_SIZE = %d\n", maxTex);
        checkGL("context-init");

        static const char *kVS =
            "#version 300 es\n"
            "layout(location = 0) in vec3 aPos;\n"
            "void main() {\n"
            "    gl_Position = vec4(aPos, 1.0);\n"
            "}\n";
        static const char *kFS =
            "#version 300 es\n"
            "precision mediump float;\n"
            "uniform vec4 uColor;\n"
            "out vec4 oColor;\n"
            "void main() {\n"
            "    oColor = uColor;\n"
            "}\n";

        GLuint prog = linkProgram(kVS, kFS);
        if (!prog) return 4;
        GLint uColor = glGetUniformLocation(prog, "uColor");
        checkGL("shader-link");

        const int W = 64, H = 64;
        GLuint tex1 = 0, rbDepth = 0, fbo1 = 0;
        glGenTextures(1, &tex1);
        glBindTexture(GL_TEXTURE_2D, tex1);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);

        glGenRenderbuffers(1, &rbDepth);
        glBindRenderbuffer(GL_RENDERBUFFER, rbDepth);
        glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH_COMPONENT24, W, H);

        glGenFramebuffers(1, &fbo1);
        glBindFramebuffer(GL_FRAMEBUFFER, fbo1);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex1, 0);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_ATTACHMENT, GL_RENDERBUFFER, rbDepth);
        GLenum st1 = glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (st1 != GL_FRAMEBUFFER_COMPLETE) {
            fprintf(stderr, "FAIL: fbo1 incomplete status=0x%04x\n", (unsigned)st1);
            return 5;
        }
        printf("PASS [fbo1-complete] 64x64 RGBA8+DEPTH24\n");

        // Test 1: Clear blue + red lower-left [-1..0,-1..0] + green upper-right [0..1,0..1]
        glViewport(0, 0, W, H);
        glDisable(GL_SCISSOR_TEST);
        glDisable(GL_DEPTH_TEST);
        glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
        glClearDepthf(1.0f);
        glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);

        glUseProgram(prog);
        glUniform4f(uColor, 1.0f, 0.0f, 0.0f, 1.0f);
        drawQuad(0, -1.0f, -1.0f, 0.0f, 0.0f, 0.5f);
        glUniform4f(uColor, 0.0f, 1.0f, 0.0f, 1.0f);
        drawQuad(0,  0.0f,  0.0f, 1.0f, 1.0f, 0.5f);
        glFinish();
        checkGL("test1-draw");

        uint8_t pixels[W * H * 4];
        memset(pixels, 0, sizeof(pixels));
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        checkGL("test1-readback");
        expectPixel(pixels, W, 16, 16, 255,   0,   0, 255, 2, "t1-lower-left-red");
        expectPixel(pixels, W, 48, 48,   0, 255,   0, 255, 2, "t1-upper-right-green");
        expectPixel(pixels, W, 16, 48,   0,   0, 255, 255, 2, "t1-upper-left-blue");
        expectPixel(pixels, W, 48, 16,   0,   0, 255, 255, 2, "t1-lower-right-blue");

        // Test 2: Depth test + Scissor test on lower-left (0,0,32,32)
        glEnable(GL_DEPTH_TEST);
        glDepthFunc(GL_LESS);
        glEnable(GL_SCISSOR_TEST);
        glScissor(0, 0, 32, 32);
        glUniform4f(uColor, 1.0f, 1.0f, 0.0f, 1.0f); // yellow at z = -0.5 (closer -> depth 0.25)
        drawQuad(0, -1.0f, -1.0f, 1.0f, 1.0f, -0.5f);
        glUniform4f(uColor, 1.0f, 0.0f, 1.0f, 1.0f); // magenta at z = +0.5 (farther -> depth 0.75, MUST FAIL depth test)
        drawQuad(0, -1.0f, -1.0f, 1.0f, 1.0f,  0.5f);
        glDisable(GL_SCISSOR_TEST);
        glDisable(GL_DEPTH_TEST);
        glFinish();
        checkGL("test2-depth-scissor");

        memset(pixels, 0, sizeof(pixels));
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        expectPixel(pixels, W, 16, 16, 255, 255,   0, 255, 2, "t2-depth-scissor-yellow");
        expectPixel(pixels, W, 48, 48,   0, 255,   0, 255, 2, "t2-scissor-preserved-green");

        // Test 3: glBlitFramebuffer FBO1 -> FBO2 (exercises setViewportTransformEnabled:NO pixel->NDC)
        GLuint tex2 = 0, fbo2 = 0;
        glGenTextures(1, &tex2);
        glBindTexture(GL_TEXTURE_2D, tex2);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, W, H, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
        glGenFramebuffers(1, &fbo2);
        glBindFramebuffer(GL_FRAMEBUFFER, fbo2);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex2, 0);
        if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE) {
            fprintf(stderr, "FAIL: fbo2 incomplete\n");
            gFailures++;
        }
        glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glBindFramebuffer(GL_READ_FRAMEBUFFER, fbo1);
        glBindFramebuffer(GL_DRAW_FRAMEBUFFER, fbo2);
        glBlitFramebuffer(0, 0, W, H, 0, 0, W, H, GL_COLOR_BUFFER_BIT, GL_NEAREST);
        glBindFramebuffer(GL_FRAMEBUFFER, fbo2);
        glFinish();
        checkGL("test3-blit");
        memset(pixels, 0, sizeof(pixels));
        glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
        expectPixel(pixels, W, 16, 16, 255, 255,   0, 255, 2, "t3-blit-lower-left-yellow");
        expectPixel(pixels, W, 48, 48,   0, 255,   0, 255, 2, "t3-blit-upper-right-green");
        expectPixel(pixels, W, 16, 48,   0,   0, 255, 255, 2, "t3-blit-upper-left-blue");

        // Test 4: 4x MSAA renderbuffer + glBlitFramebuffer resolve (exercises setColorResolveTexture: late resolve)
        GLuint rbMsaa = 0, fboMsaa = 0;
        glGenRenderbuffers(1, &rbMsaa);
        glBindRenderbuffer(GL_RENDERBUFFER, rbMsaa);
        glRenderbufferStorageMultisample(GL_RENDERBUFFER, 4, GL_RGBA8, W, H);
        glGenFramebuffers(1, &fboMsaa);
        glBindFramebuffer(GL_FRAMEBUFFER, fboMsaa);
        glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rbMsaa);
        GLenum stMs = glCheckFramebufferStatus(GL_FRAMEBUFFER);
        if (stMs != GL_FRAMEBUFFER_COMPLETE) {
            fprintf(stderr, "FAIL: fboMsaa incomplete status=0x%04x\n", (unsigned)stMs);
            gFailures++;
        } else {
            glClearColor(1.0f, 0.0f, 1.0f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            glUniform4f(uColor, 0.0f, 1.0f, 1.0f, 1.0f);
            drawQuad(0, -1.0f, -1.0f, 0.0f, 0.0f, 0.0f);
            glBindFramebuffer(GL_READ_FRAMEBUFFER, fboMsaa);
            glBindFramebuffer(GL_DRAW_FRAMEBUFFER, fbo2);
            glBlitFramebuffer(0, 0, W, H, 0, 0, W, H, GL_COLOR_BUFFER_BIT, GL_NEAREST);
            glBindFramebuffer(GL_FRAMEBUFFER, fbo2);
            glFinish();
            checkGL("test4-msaa-resolve");
            memset(pixels, 0, sizeof(pixels));
            glReadPixels(0, 0, W, H, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
            expectPixel(pixels, W, 16, 16,   0, 255, 255, 255, 3, "t4-msaa-lower-left-cyan");
            expectPixel(pixels, W, 48, 48, 255,   0, 255, 255, 3, "t4-msaa-upper-right-magenta");
        }

        glDeleteFramebuffers(1, &fboMsaa);
        glDeleteRenderbuffers(1, &rbMsaa);
        glDeleteFramebuffers(1, &fbo2);
        glDeleteTextures(1, &tex2);
        glDeleteFramebuffers(1, &fbo1);
        glDeleteRenderbuffers(1, &rbDepth);
        glDeleteTextures(1, &tex1);
        glDeleteProgram(prog);
        [EAGLContext setCurrentContext:nil];

        if (gFailures == 0) {
            printf("GLES3_SMOKE_ALL_PASS\n");
            return 0;
        }
        fprintf(stderr, "GLES3_SMOKE_FAILED failures=%d\n", gFailures);
        return 1;
    }
}
