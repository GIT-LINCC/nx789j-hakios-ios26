#pragma once
#ifdef __OBJC__
#import <Metal/Metal.h>
#ifndef MTLLanguageVersion3_1
#define MTLLanguageVersion3_1 ((MTLLanguageVersion)((3 << 16) + 1))
#endif
#ifndef MTL_MATH_MODE_COMPAT
#define MTL_MATH_MODE_COMPAT 1
enum {
    MTLMathModeSafe = 0,
    MTLMathModeRelaxed = 1,
    MTLMathModeFast = 2,
};
enum {
    MTLMathFloatingPointFunctionsFast = 0,
    MTLMathFloatingPointFunctionsPrecise = 1,
};
#endif
#ifndef MTLTextureUsageShaderAtomic
#define MTLTextureUsageShaderAtomic ((MTLTextureUsage)0x0020)
#endif
typedef MTLArgumentAccess MTLBindingAccess;
#endif
