# Adler-32's two remainders as MSVC wrote them in the Ardamax stub: the
# first divisor through a copy (`xor edx, edx; mov ebx, 0xfff1; mov esi,
# ebx; div esi`), edx zeroed two instructions before its div.
# rsobjdump's tests/fixtures/decompile/divzero.o (gcc -m32 -c).
        .intel_syntax noprefix
        .globl adl2
adl2:
        push ebx
        push esi
        push edi
        mov esi, [esp+16]
        mov edi, [esp+20]
        mov ecx, [esp+24]
1:
        add esi, ecx
        add edi, esi
        mov eax, esi
        xor edx, edx
        mov ebx, 0xfff1
        mov esi, ebx
        div esi
        mov eax, edi
        mov esi, edx
        xor edx, edx
        div ebx
        dec ecx
        mov edi, edx
        jnz 1b
        mov eax, edi
        shl eax, 16
        or eax, esi
        pop edi
        pop esi
        pop ebx
        ret
