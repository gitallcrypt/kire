# A function at an odd address, imported (change 1092).
# gcc -shared -nostdlib -o liboddlib.so oddlib.s
# printf 'int odd(void); int main(){return odd()+1;}' > m.c; gcc -O1 -ffile-prefix-map=$PWD=. -o oddmain m.c -L. -loddlib
.intel_syntax noprefix
.text
.balign 16
.globl even
.type even,@function
even: ret
.size even,1
.globl odd
.type odd,@function
odd: mov eax,1
 ret
.size odd,6
