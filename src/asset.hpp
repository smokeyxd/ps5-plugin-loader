#pragma once

// Puts a file into the payload, from ploader_NAME to ploader_NAME_end.
#define PLOADER_ASSET(name, file)                                    \
    __asm__(".pushsection .rodata.ploader_asset, \"a\", @progbits\n" \
            ".globl ploader_" #name ", ploader_" #name "_end\n"      \
            "ploader_" #name ": .incbin \"" file "\"\n"              \
            "ploader_" #name "_end: .byte 0\n"                       \
            ".popsection\n");                                        \
    extern "C" const char ploader_##name[], ploader_##name##_end[]
