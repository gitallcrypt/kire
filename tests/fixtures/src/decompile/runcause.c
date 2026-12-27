/* Change 976: functions that ran differently from the binary, by cause
   (gcc -O2 -g). */
#include <math.h>
#include <stdio.h>
#include <string.h>

/* `fmod` worked out with x87's `fprem`, called again only for `errno`. */
__attribute__((noinline)) double modulo(double m, double n)
{
	double r = fmod(m, n);
	if ((r > 0) ? n < 0 : (r < 0 && n != r))
		r += n;
	return r;
}

/* A jump table whose address is kept in a register across the loop, the
   way out (with its `pop`s) laid out before the switch. */
__attribute__((noinline)) void put(const char *s) { fputs(s, stdout); }
void ascii(const unsigned char *p);
__asm__(".text\n.globl ascii\n.type ascii, @function\nascii:\n"
	"	push %rbp\n"
	"	push %rbx\n"
	"	sub $8, %rsp\n"
	"	lea .Ltable(%rip), %rbp\n"
	"	mov %rdi, %rbx\n"
	"1:	movzbl (%rbx), %eax\n"
	"	add $1, %rbx\n"
	"	cmp $3, %al\n"
	"	jbe 3f\n"
	"	cmp $122, %al\n"
	"	jne 1b\n"
	"	add $8, %rsp\n"
	"	pop %rbx\n"
	"	pop %rbp\n"
	"	ret\n"
	"3:	movslq (%rbp,%rax,4), %rax\n"
	"	add %rbp, %rax\n"
	"	jmp *%rax\n"
	".Lc0:	lea .Ls0(%rip), %rdi\n"
	"	call put\n"
	"	jmp 1b\n"
	".Lc1:	lea .Ls1(%rip), %rdi\n"
	"	call put\n"
	"	jmp 1b\n"
	".Lc2:	lea .Ls2(%rip), %rdi\n"
	"	call put\n"
	"	jmp 1b\n"
	".size ascii, .-ascii\n"
	".section .rodata\n"
	".align 4\n"
	".Ltable:	.long .Lc0-.Ltable, .Lc1-.Ltable, .Lc2-.Ltable, .Lc1-.Ltable\n"
	".Ls0:	.asciz \"zero\"\n"
	".Ls1:	.asciz \"one or three\"\n"
	".Ls2:	.asciz \"two\"\n"
	".text\n");

/* A loop from the second name on. */
static const char names[8][7] = { "", "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS" };
__attribute__((noinline)) void list(void)
{
	for (int i = 1; i < 8; i++)
		if (names[i][0])
			printf("%2u) %s\n", i, names[i]);
}

/* A compare, a string stored, the branch. */
int text(const char *s, char *to, int k);
__asm__(".text\n.globl text\n.type text, @function\ntext:\n"
	"	push %rbx\n"
	"	sub $32, %rsp\n"
	"	movabsq $0x5420455441455243, %rax\n"
	"	cmpb $0, 11(%rdi)\n"
	"	movq %rax, (%rsp)\n"
	"	movabsq $0x7820454c42415420, %rax\n"
	"	movq %rax, 6(%rsp)\n"
	"	movw $0, 14(%rsp)\n"
	"	je 1f\n"
	"	mov %rsp, %rdi\n"
	"	call put\n"
	"	mov $1, %eax\n"
	"	jmp 2f\n"
	"1:	mov %rsp, %rdi\n"
	"	call puts@PLT\n"
	"	xor %eax, %eax\n"
	"2:	add $32, %rsp\n"
	"	pop %rbx\n"
	"	ret\n"
	".size text, .-text\n");

/* `s[0] -= n; s[1] += n;` in one register, `movss` putting the first in. */
void flush(unsigned *s, unsigned n);
__asm__(".globl flush\n.type flush, @function\nflush:\n"
	"	movd %esi, %xmm2\n"
	"	pshufd $0xe0, %xmm2, %xmm6\n"
	"	movq (%rdi), %xmm0\n"
	"	movdqa %xmm0, %xmm1\n"
	"	paddd %xmm6, %xmm0\n"
	"	psubd %xmm6, %xmm1\n"
	"	movss %xmm1, %xmm0\n"
	"	movq %xmm0, (%rdi)\n"
	"	ret\n"
	".size flush, .-flush\n");

int main(int argc, char **argv)
{
	unsigned s[2] = { 9, 1 };
	char b[16];
	printf("%g\n", modulo(argc, 3));
	ascii((const unsigned char *)"\1\2\3z");
	list();
	flush(s, 3);
	return text("abcdefghijkl", b, argc) + s[0] + s[1];
}
