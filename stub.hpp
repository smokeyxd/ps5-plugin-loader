#pragma once

// This runs inside the game, on one of its own threads. That thread was taken out
// of the middle of something and has to go back to the exact same instruction, so
// every register is saved and restored, the vector state too.

#include <stddef.h>
#include <stdint.h>

constexpr size_t kStubPage = 0x4000;
constexpr size_t kContextOffset = kStubPage;
constexpr size_t kRegionSize = kStubPage * 2;

constexpr uint64_t kContextMagic = 0x3172656461306c70ULL;

constexpr uint32_t kFlagNewThread = 1;

enum LoadState : uint32_t {
	kStateArmed = 0,
	kStateLoading = 1,
	kStateEntry = 2,
	kStateDone = 3,
};

struct LoadContext {
	uint64_t resume;
	uint64_t load_start_module; // 0 = the module is already loaded
	uint64_t find_symbol; // 0 = do not look for plugin_load
	uint64_t entry;
	int64_t  result;
	int64_t  entry_result;
	uint64_t pthread_create;
	uint64_t attr_init;
	uint64_t attr_setstacksize;
	int64_t  create_result;
	uint64_t thread;
	uint64_t attr;
	uint32_t state;
	uint32_t flags;
	uint64_t stack_size;
	uint64_t magic;
	uint64_t reserved;
	char     symbol[0x20];
	char     path[0x100];
};

static_assert(offsetof(LoadContext, resume) == 0x00, "stub layout");
static_assert(offsetof(LoadContext, load_start_module) == 0x08, "stub layout");
static_assert(offsetof(LoadContext, find_symbol) == 0x10, "stub layout");
static_assert(offsetof(LoadContext, entry) == 0x18, "stub layout");
static_assert(offsetof(LoadContext, result) == 0x20, "stub layout");
static_assert(offsetof(LoadContext, entry_result) == 0x28, "stub layout");
static_assert(offsetof(LoadContext, pthread_create) == 0x30, "stub layout");
static_assert(offsetof(LoadContext, attr_init) == 0x38, "stub layout");
static_assert(offsetof(LoadContext, attr_setstacksize) == 0x40, "stub layout");
static_assert(offsetof(LoadContext, create_result) == 0x48, "stub layout");
static_assert(offsetof(LoadContext, thread) == 0x50, "stub layout");
static_assert(offsetof(LoadContext, attr) == 0x58, "stub layout");
static_assert(offsetof(LoadContext, state) == 0x60, "stub layout");
static_assert(offsetof(LoadContext, flags) == 0x64, "stub layout");
static_assert(offsetof(LoadContext, stack_size) == 0x68, "stub layout");
static_assert(offsetof(LoadContext, symbol) == 0x80, "stub layout");
static_assert(offsetof(LoadContext, path) == 0xa0, "stub layout");
static_assert(sizeof(LoadContext) <= kStubPage, "stub layout");

extern "C" {
	extern const uint8_t ploader_stub[];
	extern const uint8_t ploader_stub_enter[];
	extern const uint8_t ploader_stub_end[];
}

__asm__(R"(
	.intel_syntax noprefix
	.pushsection .rodata.ploader_stub, "a", @progbits
	.balign 16
	.globl ploader_stub, ploader_stub_enter, ploader_stub_end

ploader_stub:
.Lploader_stub:
	# A thread that was stopped in a system call which gets restarted comes back
	# two bytes early, at the "jmp" right before ploader_stub_enter. It has to
	# return to the system call instruction then.
.Lrestarted:
	lea     rsp, [rsp - 0x100]
	pushfq
	sub     qword ptr [rip + .Lploader_stub + 0x4000], 2
	popfq
	lea     rsp, [rsp + 0x100]
	jmp     .Lploader_enter
	jmp     .Lrestarted

ploader_stub_enter:
.Lploader_enter:
	# Red zone: the interrupted function may keep data below its stack pointer.
	# lea because sub would change the flags.
	lea     rsp, [rsp - 0x100]
	pushfq
	push    rax
	push    rbx
	push    rcx
	push    rdx
	push    rsi
	push    rdi
	push    rbp
	push    r8
	push    r9
	push    r10
	push    r11
	push    r12
	push    r13
	push    r14
	push    r15
	cld
	mov     rbp, rsp
	lea     rbx, [rip + .Lploader_stub + 0x4000]

	# xsave area: 512 legacy + 64 header + 256 AVX
	sub     rsp, 0x340
	and     rsp, -64
	mov     r12, rsp
	xor     eax, eax
	mov     [r12 + 0x200], rax
	mov     [r12 + 0x208], rax
	mov     [r12 + 0x210], rax
	mov     [r12 + 0x218], rax
	mov     [r12 + 0x220], rax
	mov     [r12 + 0x228], rax
	mov     [r12 + 0x230], rax
	mov     [r12 + 0x238], rax
	mov     eax, 7
	xor     edx, edx
	# The kernel only sets this state up on first use, stmxcsr is that use.
	stmxcsr [r12 + 0x18]
	xsave64 [r12]
	fninit

	test    dword ptr [rbx + 0x64], 1
	jnz     .Lnew_thread
	mov     rdi, rbx
	call    .Lload
	jmp     .Lleave

.Lnew_thread:
	xor     r13d, r13d
	mov     rax, [rbx + 0x38]
	test    rax, rax
	jz      .Lcreate
	lea     rdi, [rbx + 0x58]
	call    rax
	test    eax, eax
	jnz     .Lcreate
	lea     rdi, [rbx + 0x58]
	mov     rsi, [rbx + 0x68]
	call    qword ptr [rbx + 0x40]
	test    eax, eax
	jnz     .Lcreate
	lea     r13, [rbx + 0x58]
.Lcreate:
	lea     rdi, [rbx + 0x50]
	mov     rsi, r13
	lea     rdx, [rip + .Lload]
	mov     rcx, rbx
	call    qword ptr [rbx + 0x30]
	cdqe
	test    rax, rax
	jz      .Lcreated
	test    r13, r13
	jz      .Lcreated
	xor     r13d, r13d
	jmp     .Lcreate
.Lcreated:
	mov     [rbx + 0x48], rax

.Lleave:
	mov     eax, 7
	xor     edx, edx
	stmxcsr [r12 - 8]
	xrstor64 [r12]
	mov     rsp, rbp
	pop     r15
	pop     r14
	pop     r13
	pop     r12
	pop     r11
	pop     r10
	pop     r9
	pop     r8
	pop     rbp
	pop     rdi
	pop     rsi
	pop     rdx
	pop     rcx
	pop     rbx
	pop     rax
	popfq
	lea     rsp, [rsp + 0x100]
	jmp     qword ptr [rip + .Lploader_stub + 0x4000]

.Lload:
	push    rbx
	mov     rbx, rdi
	mov     dword ptr [rbx + 0x60], 1
	mov     rax, [rbx + 0x08]
	test    rax, rax
	jz      .Lentry
	lea     rdi, [rbx + 0xa0]
	xor     esi, esi
	xor     edx, edx
	xor     ecx, ecx
	xor     r8d, r8d
	xor     r9d, r9d
	call    rax
	cdqe
	mov     [rbx + 0x20], rax
	test    eax, eax
	jle     .Ldone
	mov     rcx, [rbx + 0x10]
	test    rcx, rcx
	jz      .Lentry
	mov     edi, eax
	lea     rsi, [rbx + 0x80]
	lea     rdx, [rbx + 0x18]
	call    rcx
.Lentry:
	mov     rax, [rbx + 0x18]
	test    rax, rax
	jz      .Ldone
	mov     dword ptr [rbx + 0x60], 2
	xor     edi, edi
	xor     esi, esi
	call    rax
	cdqe
	mov     [rbx + 0x28], rax
.Ldone:
	mov     dword ptr [rbx + 0x60], 3
	xor     eax, eax
	pop     rbx
	ret
ploader_stub_end:
	.popsection
	.att_syntax prefix
)");

inline size_t stub_size()
{
	return (size_t)(ploader_stub_end - ploader_stub);
}

inline size_t stub_entry_offset()
{
	return (size_t)(ploader_stub_enter - ploader_stub);
}
